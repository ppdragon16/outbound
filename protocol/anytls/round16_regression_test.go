package anytls

import (
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
)

type failFirstWriteConn struct {
	net.Conn
	writeCalls atomic.Int32
	closed     atomic.Bool
	failErr    error
}

func (c *failFirstWriteConn) Write(p []byte) (int, error) {
	if c.writeCalls.Add(1) == 1 {
		return 1, c.failErr
	}
	return len(p), nil
}

func (c *failFirstWriteConn) Close() error {
	c.closed.Store(true)
	return nil
}

func (c *failFirstWriteConn) SetWriteDeadline(time.Time) error { return nil }
func (c *failFirstWriteConn) SetReadDeadline(time.Time) error  { return nil }

func TestSessionWriteBrokenRejectsSubsequentWritesAndClosesMultiplexed(t *testing.T) {
	injectErr := errors.New("injected partial write error")
	fc := &failFirstWriteConn{failErr: injectErr}
	s := newSession(fc, 1)
	s.sendPadding = false

	// Attach a multiplexed stream so activeStreams > 0 triggers teardown.
	st := newStream(s, 1)
	s.streamLock.Lock()
	s.streams = make(map[uint32]*stream)
	s.streams[1] = st
	s.activeStreams.Store(1)
	s.streamLock.Unlock()

	_, err := s.writeConnWithDeadline([]byte("first-frame"), time.Time{})
	if !errors.Is(err, injectErr) {
		t.Fatalf("first writeConn err = %v, want %v", err, injectErr)
	}
	if !s.writeBroken.Load() {
		t.Fatal("expected writeBroken to be set")
	}

	// Second write must fail fast without writing to the underlying conn.
	_, err = s.writeConnWithDeadline([]byte("second-frame"), time.Time{})
	if err == nil {
		t.Fatal("second writeConn unexpectedly succeeded after writeBroken")
	}
	if got := fc.writeCalls.Load(); got != 1 {
		t.Fatalf("underlying Write called %d times, want 1", got)
	}

	// Multiplexed session must tear down asynchronously so sibling streams fail fast.
	deadline := time.Now().Add(2 * time.Second)
	for (!s.Closed() || !fc.closed.Load()) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !s.Closed() || !fc.closed.Load() {
		t.Fatal("multiplexed session was not closed after writeBroken")
	}
}

func TestPacketStreamRejectsInvalidAddrPort(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	s := newSession(c1, 1)
	st := newStream(s, 1)
	ps := &packetStream{stream: st}

	var dropped *netproxy.ErrDatagramDropped
	if _, err := ps.WriteToAddrPort([]byte("hi"), netip.AddrPort{}); !errors.As(err, &dropped) {
		t.Fatalf("WriteToAddrPort(invalid) err = %v, want *netproxy.ErrDatagramDropped", err)
	}
}
