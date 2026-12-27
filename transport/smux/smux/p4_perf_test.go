package smux

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestClientSessionOmitsChAccepts(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	cfg := *DefaultConfig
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

	if cli.chAccepts != nil {
		t.Fatalf("expected client session chAccepts to be nil, got cap=%d", cap(cli.chAccepts))
	}
	if cap(srv.chAccepts) != defaultAcceptBacklog {
		t.Fatalf("expected server session chAccepts cap=%d, got %d", defaultAcceptBacklog, cap(srv.chAccepts))
	}

	// Send an unexpected cmdSYN from server to client; client must ignore it
	// without leaking into cli.streams or blocking recvLoop on nil chAccepts.
	if _, err := srv.OpenStream(); err != nil {
		t.Fatalf("srv.OpenStream: %v", err)
	}

	// Normal client -> server stream must still work end-to-end.
	srvDone := make(chan error, 1)
	go func() {
		st, err := srv.AcceptStream()
		if err != nil {
			srvDone <- err
			return
		}
		defer st.Close()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(st, buf); err != nil {
			srvDone <- err
			return
		}
		_, err = st.Write(buf)
		srvDone <- err
	}()

	st, err := cli.OpenStream()
	if err != nil {
		t.Fatalf("cli.OpenStream: %v", err)
	}
	defer st.Close()
	if _, err := st.Write([]byte("ping")); err != nil {
		t.Fatalf("st.Write: %v", err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(st, echo); err != nil {
		t.Fatalf("io.ReadFull: %v", err)
	}
	if !bytes.Equal(echo, []byte("ping")) {
		t.Fatalf("echo = %q, want %q", echo, "ping")
	}
	if err := <-srvDone; err != nil {
		t.Fatalf("server stream error: %v", err)
	}

	// Only the client-initiated stream should exist on the client session.
	cli.streamLock.Lock()
	numStreams := len(cli.streams)
	cli.streamLock.Unlock()
	if numStreams != 1 {
		t.Fatalf("client streams len = %d, want 1", numStreams)
	}

	// AcceptStream on client with a short deadline returns ErrTimeout.
	_ = cli.SetDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := cli.AcceptStream(); !errors.Is(err, ErrTimeout) {
		t.Fatalf("cli.AcceptStream() err = %v, want ErrTimeout", err)
	}

	// After close, AcceptStream returns io.ErrClosedPipe.
	_ = cli.SetDeadline(time.Time{})
	_ = cli.Close()
	if _, err := cli.AcceptStream(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("cli.AcceptStream() after Close err = %v, want io.ErrClosedPipe", err)
	}
}

func TestSmuxDeadlineReuseAllocs(t *testing.T) {
	var d smuxDeadline
	defer d.close()

	future := time.Now().Add(time.Hour)
	// Warm up timer and channel.
	d.set(future)

	allocsRefresh := testing.AllocsPerRun(100, func() {
		d.set(future)
	})
	if allocsRefresh != 0 {
		t.Fatalf("repeated set(future) allocs = %.2f, want 0", allocsRefresh)
	}

	allocsToggle := testing.AllocsPerRun(100, func() {
		d.set(time.Time{})
		d.set(future)
	})
	if allocsToggle != 0 {
		t.Fatalf("alternating set(Zero)/set(future) allocs = %.2f, want 0", allocsToggle)
	}
}

func TestSmuxDeadlineSemanticsAndRace(t *testing.T) {
	var d smuxDeadline
	defer d.close()

	// Parked timer after set(future) -> set(Zero) reports no deadline.
	d.set(time.Now().Add(time.Hour))
	d.set(time.Time{})
	if ch, expired := d.wait(); ch != nil || expired {
		t.Fatalf("after clear: wait() = (%v, %v), want (nil, false)", ch, expired)
	}

	// Past deadline after parked timer must immediately report expired.
	d.set(time.Now().Add(-time.Second))
	if ch, expired := d.wait(); ch != closedDeadlineCh || !expired {
		t.Fatalf("after past deadline: wait() = (%v, %v), want (closedDeadlineCh, true)", ch, expired)
	}

	// Real timer expiry closes channel, and re-arming afterwards works cleanly.
	d.set(time.Now().Add(20 * time.Millisecond))
	ch, expired := d.wait()
	if expired || ch == nil {
		t.Fatalf("after future deadline: wait() = (%v, %v), want (non-nil, false)", ch, expired)
	}
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("timer did not fire within 1s")
	}
	if ch2, expired2 := d.wait(); ch2 != closedDeadlineCh || !expired2 {
		t.Fatalf("after expiry: wait() = (%v, %v), want (closedDeadlineCh, true)", ch2, expired2)
	}

	// Re-arm after expiry allocates a fresh timer/channel and fires normally.
	d.set(time.Now().Add(20 * time.Millisecond))
	ch3, expired3 := d.wait()
	if expired3 || ch3 == nil {
		t.Fatalf("after re-arm: wait() = (%v, %v), want (non-nil, false)", ch3, expired3)
	}
	select {
	case <-ch3:
	case <-time.After(time.Second):
		t.Fatal("re-armed timer did not fire within 1s")
	}

	// Concurrent stress test under -race.
	var sd smuxDeadline
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; ; j++ {
				select {
				case <-stop:
					return
				default:
				}
				switch (id + j) % 4 {
				case 0:
					sd.set(time.Now().Add(time.Duration(j%3) * 100 * time.Microsecond))
				case 1:
					sd.set(time.Now().Add(time.Hour))
				case 2:
					sd.set(time.Time{})
				case 3:
					sd.set(time.Now().Add(-time.Second))
				}
			}
		}(i)
	}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_, _ = sd.wait()
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	sd.close()
	close(stop)
	wg.Wait()
}
