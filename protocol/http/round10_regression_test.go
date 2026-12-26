package http

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

type round10FailingDialer struct{ err error }

func (f round10FailingDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, f.err
}
func (f round10FailingDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, f.err
}
func (f round10FailingDialer) Alive() bool       { return false }
func (f round10FailingDialer) Connect() error    { return nil }
func (f round10FailingDialer) Disconnect() error { return nil }

func TestHTTPConnPreHandshakeReadDeadline(t *testing.T) {
	c := NewConn(nil, nil, "example.com:443", "tcp")
	defer c.Close()

	if err := c.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	var buf [8]byte
	_, err := c.Read(buf[:])
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("pre-handshake Read err = %v, want os.ErrDeadlineExceeded", err)
	}
}

func TestHTTP2ConnDeadlines(t *testing.T) {
	pr, pw := io.Pipe()
	_, respPW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	// Close respBody when ctx is canceled (mimicking http2 stream cancel).
	go func() {
		<-ctx.Done()
		_ = respPW.CloseWithError(ctx.Err())
		_ = pr.CloseWithError(ctx.Err())
	}()
	respPR, respWriter := io.Pipe()
	go func() {
		<-ctx.Done()
		_ = respWriter.CloseWithError(ctx.Err())
	}()

	h := newHTTP2Conn(nil, pw, respPR)
	h.cancel = cancel
	defer h.Close()

	// 1. Pre-expired read deadline returns os.ErrDeadlineExceeded without canceling stream.
	_ = h.SetReadDeadline(time.Now().Add(-time.Second))
	var buf [8]byte
	if _, err := h.Read(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("pre-expired Read err = %v, want os.ErrDeadlineExceeded", err)
	}
	if ctx.Err() != nil {
		t.Fatal("pre-expired read deadline should not cancel idle h2 stream")
	}

	// 2. Clearing deadline restores normal reads.
	_ = h.SetReadDeadline(time.Time{})
	go func() { _, _ = respWriter.Write([]byte("ok")) }()
	n, err := h.Read(buf[:])
	if err != nil || string(buf[:n]) != "ok" {
		t.Fatalf("Read after clearing deadline = (%q, %v), want (\"ok\", nil)", string(buf[:n]), err)
	}

	// 3. In-flight read deadline aborts blocked read with os.ErrDeadlineExceeded.
	_ = h.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
	_, err = h.Read(buf[:])
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("in-flight Read deadline err = %v, want os.ErrDeadlineExceeded", err)
	}
}

func TestHTTPConnFailedHandshakeReadVsWriteTo(t *testing.T) {
	dialErr := errors.New("dial boom")
	c := NewConn(round10FailingDialer{err: dialErr}, &HttpProxy{Addr: "127.0.0.1:1"}, "example.com:443", "tcp")
	defer c.Close()

	if _, err := c.Write([]byte("hello")); !errors.Is(err, dialErr) {
		t.Fatalf("Write err = %v, want %v", err, dialErr)
	}

	var buf [8]byte
	if n, err := c.Read(buf[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("Read after failed handshake = (%d, %v), want (0, io.EOF)", n, err)
	}

	var dst bytes.Buffer
	if n, err := c.WriteTo(&dst); n != 0 || err != nil {
		t.Fatalf("WriteTo after failed handshake = (%d, %v), want (0, nil)", n, err)
	}
}

func TestHTTP2ConnConcurrentWritesRefcount(t *testing.T) {
	pr, pw := io.Pipe()
	respPR, respPW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-ctx.Done()
		_ = pr.CloseWithError(ctx.Err())
		_ = respPW.CloseWithError(ctx.Err())
	}()

	h := newHTTP2Conn(nil, pw, respPR)
	h.cancel = cancel
	defer h.Close()

	w1Done := make(chan error, 1)
	w2Done := make(chan error, 1)
	go func() {
		_, err := h.Write([]byte("first"))
		w1Done <- err
	}()
	go func() {
		_, err := h.Write([]byte("second"))
		w2Done <- err
	}()

	// Wait until both goroutines have entered Write (inWrite == 2).
	deadline := time.Now().Add(time.Second)
	for {
		h.dlMu.Lock()
		n := h.writeDL.inFlight
		h.dlMu.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for 2 concurrent writes, got inWrite=%d", n)
		}
		time.Sleep(time.Millisecond)
	}

	// Drain only the first write so one writer finishes and decrements inWrite
	// from 2 to 1 while the second writer remains blocked on the pipe.
	var tmp [16]byte
	if _, err := pr.Read(tmp[:]); err != nil {
		t.Fatalf("pipe Read: %v", err)
	}
	select {
	case err := <-w1Done:
		if err != nil {
			t.Fatalf("first Write err = %v", err)
		}
	case err := <-w2Done:
		if err != nil {
			t.Fatalf("first completed Write err = %v", err)
		}
		// Swap so w2Done tracks the still-blocked writer.
		w2Done = w1Done
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for first Write to return")
	}

	// Now set a short write deadline: because inWrite is still 1 (refcounted),
	// expiration must cancel the stream and unblock the second writer.
	if err := h.SetWriteDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	select {
	case err := <-w2Done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("second Write err = %v, want os.ErrDeadlineExceeded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("second concurrent Write hung: inWrite refcount was lost when first Write returned")
	}
}
