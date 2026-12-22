package anytls

import (
	"net"
	"sync"
	"testing"
	"time"
)

type round12DeadlineConn struct {
	net.Conn
	mu            sync.Mutex
	writeDeadline time.Time
}

func (c *round12DeadlineConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return nil
}

func (c *round12DeadlineConn) getWriteDeadline() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writeDeadline
}

func TestSetUserWriteDeadlineDoesNotClobberActiveProbeDeadline(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	dc := &round12DeadlineConn{Conn: c1}
	s := &session{conn: dc}

	probeDeadline := time.Now().Add(5 * time.Second)
	s.writeDeadlineMu.Lock()
	s.activeWriteDeadline = probeDeadline
	_ = s.conn.SetWriteDeadline(probeDeadline)
	s.writeDeadlineMu.Unlock()

	// Simulating sessionConn.Close setting an immediate deadline while Probe
	// holds activeWriteDeadline must NOT shorten s.conn's deadline.
	if err := s.setUserWriteDeadline(time.Now()); err != nil {
		t.Fatalf("setUserWriteDeadline: %v", err)
	}
	if got := dc.getWriteDeadline(); !got.Equal(probeDeadline) {
		t.Fatalf("underlying writeDeadline = %v, want preserved probeDeadline %v", got, probeDeadline)
	}
}
