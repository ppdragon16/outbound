package mux

import (
	"errors"
	"io"
	"net"
	"testing"
)

func TestOpenStreamRejectsClosedSession(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	s := newSession(c1, 0)
	_ = s.Close()

	if _, err := s.openStream("tcp", "1.1.1.1", 80); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("openStream on closed session = %v, want io.ErrClosedPipe", err)
	}
	if got := s.ActiveStreams(); got != 0 {
		t.Fatalf("ActiveStreams after rejected openStream = %d, want 0", got)
	}
}
