package mux

import (
	"errors"
	"net"
	"testing"
)

func TestStreamWriteAfterCloseWriteReturnsErrClosed(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		buf := make([]byte, 256)
		for {
			if _, err := c2.Read(buf); err != nil {
				return
			}
		}
	}()

	sess := newSession(c1, 0)
	defer sess.Close()
	st, err := sess.openStream("tcp", "1.1.1.1", 80)
	if err != nil {
		t.Fatalf("openStream: %v", err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	if _, err := st.Write([]byte("after-fin")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed after CloseWrite, got %v", err)
	}
}
