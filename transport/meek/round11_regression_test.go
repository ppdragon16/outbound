package meek

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"
)

type continuousDownlinkTripper struct {
	mu       sync.Mutex
	received [][]byte
	gotData  chan []byte
}

func (t *continuousDownlinkTripper) RoundTrip(_ context.Context, req Request) (Response, error) {
	if len(req.Data) > 0 {
		cp := append([]byte(nil), req.Data...)
		t.mu.Lock()
		t.received = append(t.received, cp)
		t.mu.Unlock()
		select {
		case t.gotData <- cp:
		default:
		}
	}
	// Always return non-empty downlink data so currentWriteWait stays 0.
	return Response{Data: []byte("down")}, nil
}

func TestMeekClientDoesNotStarveWriteDuringContinuousDownlink(t *testing.T) {
	tripper := &continuousDownlinkTripper{gotData: make(chan []byte, 4)}
	a := newAssemblerClient(tripper, &config{
		MaxWriteSize:             1024,
		InitialPollingIntervalMs: 1,
		MinPollingIntervalMs:     1,
		MaxPollingIntervalMs:     10,
		WaitSubsequentWriteMs:    1,
		FailedRetryIntervalMs:    1,
		BackoffFactor:            1.5,
	})

	conn, err := a.NewSession(context.Background())
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer conn.Close()

	// Drain downlink continuously so readerChan never blocks keepRunning.
	stopRead := make(chan struct{})
	defer close(stopRead)
	go func() {
		buf := make([]byte, 256)
		for {
			select {
			case <-stopRead:
				return
			default:
				if _, err := conn.Read(buf); err != nil {
					return
				}
			}
		}
	}()

	// Wait briefly until currentWriteWait has transitioned to 0 via downlink.
	time.Sleep(15 * time.Millisecond)

	want := []byte("uplink-not-starved")
	if _, err := conn.Write(want); err != nil {
		t.Fatalf("Write: %v", err)
	}

	select {
	case got := <-tripper.gotData:
		if !bytes.Equal(got, want) {
			t.Fatalf("tripper got %q, want %q", got, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("client Write was starved while downlink kept currentWriteWait == 0")
	}
}
