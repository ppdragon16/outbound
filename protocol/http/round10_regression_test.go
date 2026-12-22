package http

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"
)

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
