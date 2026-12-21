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

func TestStreamWriteToReturnsNilOnNormalEOF(t *testing.T) {
	for _, ver := range []int{1, 2} {
		cfg := *DefaultConfig
		cfg.Version = ver
		cfg.KeepAliveDisabled = true

		c1, c2 := net.Pipe()
		cli, err := Client(c1, &cfg)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := Server(c2, &cfg)
		if err != nil {
			t.Fatal(err)
		}

		payload := []byte("hello-writeto-eof-contract")
		go func() {
			st, err := srv.AcceptStream()
			if err != nil {
				return
			}
			_, _ = st.Write(payload)
			_ = st.Close()
		}()

		st, err := cli.OpenStream()
		if err != nil {
			t.Fatalf("v%d OpenStream: %v", ver, err)
		}
		var dst bytes.Buffer
		n, err := st.WriteTo(&dst)
		if err != nil {
			t.Fatalf("v%d WriteTo returned %v on normal EOF, want nil (io.WriterTo contract)", ver, err)
		}
		if n != int64(len(payload)) || !bytes.Equal(dst.Bytes(), payload) {
			t.Fatalf("v%d WriteTo copied (%d, %q), want (%d, %q)", ver, n, dst.Bytes(), len(payload), payload)
		}
		_ = st.Close()
		_ = cli.Close()
		_ = srv.Close()
	}
}

func TestOpenStreamRegistersBeforeSendingSYN(t *testing.T) {
	cfg := *DefaultConfig
	cfg.KeepAliveDisabled = true
	c1, c2 := net.Pipe()
	cli, err := Client(c1, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv, err := Server(c2, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Server immediately writes and closes the stream as soon as AcceptStream returns.
	want := []byte("immediate-banner")
	go func() {
		st, err := srv.AcceptStream()
		if err != nil {
			return
		}
		_, _ = st.Write(want)
		_ = st.Close()
	}()

	st, err := cli.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// blockingWriteConn blocks its Nth Write call until release is closed so tests
// can deterministically race Session.Close with an in-flight Write.
type blockingWriteConn struct {
	mu          sync.Mutex
	writes      int
	blockOnCall int
	blocked     chan struct{}
	release     chan struct{}
	closed      chan struct{}
	closeOnce   sync.Once
}

func newBlockingWriteConn(blockOnCall int) *blockingWriteConn {
	return &blockingWriteConn{
		blockOnCall: blockOnCall,
		blocked:     make(chan struct{}),
		release:     make(chan struct{}),
		closed:      make(chan struct{}),
	}
}

func (c *blockingWriteConn) Read(p []byte) (int, error) {
	<-c.closed
	return 0, io.EOF
}

func (c *blockingWriteConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes++
	n := c.writes
	c.mu.Unlock()
	if n == c.blockOnCall {
		close(c.blocked)
		<-c.release
		// Read every byte of p after release to catch any caller buffer race
		// under -race if writeFrameInternal aliased the caller's slice.
		var sum byte
		for _, b := range p {
			sum ^= b
		}
		_ = sum
	}
	return len(p), nil
}

func (c *blockingWriteConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func TestWriteNoDeadlineCloseNoCallerBufferRace(t *testing.T) {
	cfg := *DefaultConfig
	cfg.KeepAliveDisabled = true

	// Call 1 = cmdSYN, Call 2 = first cmdPSH (blocks sendLoop).
	conn := newBlockingWriteConn(2)
	cli, err := Client(conn, &cfg)
	if err != nil {
		t.Fatal(err)
	}

	st, err := cli.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	buf1 := bytes.Repeat([]byte("A"), 1024)
	buf2 := bytes.Repeat([]byte("B"), 1024)

	errCh1 := make(chan error, 1)
	go func() {
		_, err := st.Write(buf1)
		errCh1 <- err
	}()

	// Wait until sendLoop is blocked inside conn.Write for buf1.
	<-conn.blocked

	// Enqueue a second write without any deadline while sendLoop is busy.
	errCh2 := make(chan error, 1)
	go func() {
		_, err := st.Write(buf2)
		errCh2 <- err
	}()

	// Let the second write enter s.shaper/s.sq, then close the session.
	time.Sleep(15 * time.Millisecond)
	_ = cli.Close()

	// Both writes return early on <-s.die while conn.Write is still running.
	if err := <-errCh1; !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("first Write err = %v, want io.ErrClosedPipe", err)
	}
	if err := <-errCh2; !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("second Write err = %v, want io.ErrClosedPipe", err)
	}

	// Immediately clobber both caller buffers before sendLoop's conn.Write
	// finishes. Under -race, aliasing caller memory would fail here.
	for i := range buf1 {
		buf1[i] = 0xFF
		buf2[i] = 0xEE
	}

	close(conn.release)
	select {
	case <-cli.shaperDone:
	case <-time.After(2 * time.Second):
		t.Fatal("shaperLoop did not exit after Session.Close")
	}
}
