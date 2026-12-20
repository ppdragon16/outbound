package meek

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type echoTripper struct{}

func (echoTripper) RoundTrip(ctx context.Context, req Request) (Response, error) {
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}
	out := append([]byte(nil), req.Data...)
	return Response{Data: out}, nil
}

func TestDialContextReturnsNetConnAndSurvivesDialCtxCancel(t *testing.T) {
	d, err := NewDialer("meek://127.0.0.1:443?url=https://meek.invalid/meek", nil)
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}

	// 1. An already-cancelled dial context must fail immediately.
	canceledCtx, cancelAlready := context.WithCancel(context.Background())
	cancelAlready()
	if _, err := d.DialContext(canceledCtx, "tcp", "target.example.com:80"); !errors.Is(err, context.Canceled) {
		t.Fatalf("DialContext with canceled ctx = %v, want context.Canceled", err)
	}

	// 2. DialContext must return a valid net.Conn (no type-assertion panic) whose
	//    session outlives the caller's dial context cancellation.
	dialCtx, cancelDial := context.WithTimeout(context.Background(), 5*time.Second)
	conn, err := d.DialContext(dialCtx, "tcp", "target.example.com:80")
	if err != nil {
		cancelDial()
		t.Fatalf("DialContext: %v", err)
	}
	// Cancel dial context immediately, as callers routinely defer cancel() after DialContext.
	cancelDial()

	if conn.LocalAddr() == nil {
		t.Fatal("LocalAddr returned nil")
	}
	if conn.RemoteAddr() == nil || conn.RemoteAddr().String() != "target.example.com:80" {
		t.Fatalf("RemoteAddr = %v, want target.example.com:80", conn.RemoteAddr())
	}
	_ = conn.Close()

	// 3. Exercise full Read/Write round-trip with echoTripper after dial ctx cancellation.
	assembler := newAssemblerClient(echoTripper{}, &config{
		MaxWriteSize:             65536,
		WaitSubsequentWriteMs:    5,
		InitialPollingIntervalMs: 10,
		MaxPollingIntervalMs:     50,
		MinPollingIntervalMs:     5,
		BackoffFactor:            1.5,
		FailedRetryIntervalMs:    10,
	})
	dCtx, dCancel := context.WithCancel(context.Background())
	sess, err := assembler.NewSession(dCtx)
	if err != nil {
		dCancel()
		t.Fatalf("NewSession: %v", err)
	}
	dCancel() // Dial ctx cancelled; session must remain alive!

	var _ net.Conn = sess
	payload := []byte("hello-meek-after-dial-cancel")
	if _, err := sess.Write(payload); err != nil {
		t.Fatalf("Write after dial ctx cancel: %v", err)
	}

	got := make([]byte, len(payload))
	readDone := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(sess, got)
		readDone <- err
	}()
	select {
	case err := <-readDone:
		if err != nil {
			t.Fatalf("ReadFull: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for meek echo response")
	}
	if string(got) != string(payload) {
		t.Fatalf("echo = %q, want %q", got, payload)
	}

	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := sess.Read(make([]byte, 8)); !errors.Is(err, io.EOF) {
		t.Fatalf("Read after Close = %v, want io.EOF", err)
	}
}
