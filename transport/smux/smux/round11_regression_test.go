package smux

import (
	"errors"
	"net"
	"testing"
	"time"
)

func TestStreamV1SetWriteDeadlineWakesBlockedWrite(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	cfg := *DefaultConfig
	cfg.Version = 1
	cfg.KeepAliveDisabled = true
	sess, err := Client(c1, &cfg)
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	defer sess.Close()

	// Consume the 8-byte SYN frame from OpenStream, then stop reading so
	// subsequent data writes block on the synchronous net.Pipe.
	go func() {
		var syn [8]byte
		_, _ = c2.Read(syn[:])
	}()

	st, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	// Nobody reads from c2, so Write blocks inside sendLoop/shaper.
	done := make(chan error, 1)
	go func() {
		payload := make([]byte, 4096)
		for {
			if _, err := st.Write(payload); err != nil {
				done <- err
				return
			}
		}
	}()

	time.Sleep(40 * time.Millisecond)
	if err := st.SetWriteDeadline(time.Now()); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}

	select {
	case err := <-done:
		if !errors.Is(err, ErrTimeout) {
			t.Fatalf("blocked v1 Write returned %v, want ErrTimeout", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked v1 Write did not wake up after SetWriteDeadline(now)")
	}
}

func TestStreamV2Phase1WriteTimeoutDoesNotLeakWindow(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	cfg := *DefaultConfig
	cfg.Version = 2
	cfg.KeepAliveDisabled = true
	cfg.MaxStreamBuffer = 4096
	cfg.MaxFrameSize = 4096

	cli, err := Client(c1, &cfg)
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	defer cli.Close()
	srv, err := Server(c2, &cfg)
	if err != nil {
		t.Fatalf("Server: %v", err)
	}
	defer srv.Close()

	acceptDone := make(chan *Stream, 1)
	go func() {
		st, _ := srv.AcceptStream()
		acceptDone <- st
	}()

	st, err := cli.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	srvStream := <-acceptDone
	if srvStream == nil {
		t.Fatal("AcceptStream returned nil")
	}
	defer srvStream.Close()

	// Trigger repeated Phase-1 timeouts with an already-expired write deadline.
	if err := st.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	payload := make([]byte, 4096)
	for i := range 4 {
		n, err := st.Write(payload)
		if !errors.Is(err, ErrTimeout) || n != 0 {
			t.Fatalf("iter %d: Write = (%d, %v), want (0, ErrTimeout)", i, n, err)
		}
	}
	if got := st.BytesEnqueued(); got != 0 {
		t.Fatalf("BytesEnqueued after Phase-1 timeouts = %d, want 0 (window leaked)", got)
	}

	// Clear deadline: full 4096B window must still be available without blocking.
	if err := st.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatalf("SetWriteDeadline(zero): %v", err)
	}
	writeDone := make(chan error, 1)
	go func() {
		_, err := st.Write(payload)
		writeDone <- err
	}()
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("post-timeout Write failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("v2 Write deadlocked after Phase-1 write timeouts (send window leaked)")
	}
}
