package smux

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
)

type closeWriteSpy struct {
	net.Conn
	called atomic.Bool
}

func (c *closeWriteSpy) CloseWrite() error {
	c.called.Store(true)
	return nil
}

func TestConnForwardsCloseWrite(t *testing.T) {
	spy := &closeWriteSpy{}
	var c net.Conn = &Conn{Conn: spy}
	cw, ok := c.(netproxy.CloseWriter)
	if !ok {
		t.Fatal("smux.Conn must implement netproxy.CloseWriter")
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	if !spy.called.Load() {
		t.Fatal("smux.Conn.CloseWrite did not forward to underlying conn")
	}
}

func TestSmuxConnectDisconnectClosedStateSerialized(t *testing.T) {
	s := &Smux{}
	for range 200 {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = s.Connect()
		}()
		go func() {
			defer wg.Done()
			_ = s.Disconnect()
		}()
		wg.Wait()

		// A Disconnect after concurrent Connect/Disconnect must always leave
		// the dialer closed and reject getSession with net.ErrClosed.
		_ = s.Disconnect()
		if !s.closed.Load() {
			t.Fatal("Smux.closed is false after Disconnect")
		}
		if _, err := s.getSession(context.Background()); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("getSession after Disconnect = %v, want net.ErrClosed", err)
		}
	}
}
