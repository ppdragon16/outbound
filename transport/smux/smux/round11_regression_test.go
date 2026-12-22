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
