package anytls

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"
)

type recordingDeadlineConn struct {
	nopConn
	mu             sync.Mutex
	writeDeadlines []time.Time
	lastWriteDL    time.Time
}

func (c *recordingDeadlineConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadlines = append(c.writeDeadlines, t)
	c.lastWriteDL = t
	c.mu.Unlock()
	return nil
}

func TestSessionProbeRestoresZeroWriteDeadline(t *testing.T) {
	raw := &recordingDeadlineConn{}
	s := newSession(raw, 1)
	s.sendPadding = false

	if err := s.Probe(); err != nil {
		t.Fatalf("Probe: %v", err)
	}
	raw.mu.Lock()
	last := raw.lastWriteDL
	raw.mu.Unlock()
	if !last.IsZero() {
		t.Fatalf("Probe left lingering write deadline %v, want zero", last)
	}

	// Now arm a caller write deadline and verify Probe restores it (not zero).
	wantDL := time.Now().Add(30 * time.Second).Truncate(time.Millisecond)
	if err := s.setUserWriteDeadline(wantDL); err != nil {
		t.Fatalf("setUserWriteDeadline: %v", err)
	}
	if err := s.Probe(); err != nil {
		t.Fatalf("Probe with user deadline: %v", err)
	}
	raw.mu.Lock()
	last = raw.lastWriteDL
	raw.mu.Unlock()
	if !last.Equal(wantDL) {
		t.Fatalf("Probe restored write deadline %v, want %v", last, wantDL)
	}
}

func TestPacketStreamWriteDeadlineIsolatedFromSessionConn(t *testing.T) {
	raw := &recordingDeadlineConn{}
	s := newSession(raw, 1)
	s.sendPadding = false
	ps := &packetStream{
		stream: newStream(s, 1),
		addr:   netip.MustParseAddrPort("1.1.1.1:53"),
	}
	defer ps.stream.closeRead()

	past := time.Now().Add(-time.Second)
	if err := ps.SetWriteDeadline(past); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	if _, err := ps.WriteToAddrPort([]byte("hi"), ps.addr); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("WriteToAddrPort err = %v, want os.ErrDeadlineExceeded", err)
	}
	raw.mu.Lock()
	calls := len(raw.writeDeadlines)
	raw.mu.Unlock()
	if calls != 0 {
		t.Fatalf("expired per-stream write deadline touched underlying conn %d times, want 0", calls)
	}
}

func TestSessionConnTransportEOFMarksDeadNotPooled(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()

	s := newSession(c1, 1)
	s.sendPadding = false
	sc := &sessionConn{session: s, id: 1}

	// Peer closes underlying transport cleanly without sending cmdFIN.
	_ = c2.Close()

	buf := make([]byte, 16)
	_, err := sc.Read(buf)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("Read err = %v, want io.EOF", err)
	}
	if !sc.readHadError.Load() {
		t.Fatal("transport io.EOF must set readHadError so Close destroys the dead session")
	}
	_ = sc.Close()
	if !s.Closed() {
		t.Fatal("sessionConn.Close must tear down session after transport EOF instead of returning to pool")
	}
}
