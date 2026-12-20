package smux

import (
	"net"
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
