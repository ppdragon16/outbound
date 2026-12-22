package mux

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestDeadlineNanoUnixEpochAndPreEpoch(t *testing.T) {
	if got := deadlineNano(time.Time{}); got != 0 {
		t.Fatalf("deadlineNano(zero) = %d, want 0", got)
	}
	if got := deadlineNano(time.Unix(0, 0)); got == 0 {
		t.Fatal("deadlineNano(Unix(0,0)) = 0, want non-zero expired sentinel")
	}
	if got := deadlineNano(time.Unix(-10, 0)); got == 0 {
		t.Fatal("deadlineNano(pre-epoch) = 0, want non-zero expired sentinel")
	}
}

func TestOpenStreamSkipsOccupiedIDOnWraparound(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Drain writes so openStream's SessionStatusNew write completes.
	go func() { _, _ = io.Copy(io.Discard, c2) }()

	s := newSession(c1, 0)
	defer s.Close()

	existing := newStream(s, 1)
	s.streamsMu.Lock()
	s.streams[1] = existing
	s.streamsMu.Unlock()
	// Next uint16(nextID.Add(1)) wraps to 0 -> then 1 (occupied!) -> must advance to 2.
	s.nextID.Store(0xffff)

	st, err := s.openStream("tcp", "1.1.1.1", 443)
	if err != nil {
		t.Fatalf("openStream: %v", err)
	}
	if st.id != 2 {
		t.Fatalf("allocated id = %d, want 2 (skipping occupied id 1)", st.id)
	}
	s.streamsMu.RLock()
	got1 := s.streams[1]
	s.streamsMu.RUnlock()
	if got1 != existing {
		t.Fatal("occupied stream 1 was overwritten on uint16 wraparound")
	}
}
