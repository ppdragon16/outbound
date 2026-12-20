package httpupgrade

import (
	"bufio"
	"context"
	"net"
	"sync/atomic"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
)

type closeTrackConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeTrackConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

type staticDialer struct{ conn net.Conn }

func (d *staticDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return d.conn, nil
}
func (d *staticDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, netproxy.UnsupportedTunnelTypeError
}
func (d *staticDialer) Connect() error    { return nil }
func (d *staticDialer) Disconnect() error { return nil }
func (d *staticDialer) Alive() bool       { return true }

func TestNewDialerInvalidURLDoesNotPanic(t *testing.T) {
	if _, err := NewDialer("://bad-url", &staticDialer{}); err == nil {
		t.Fatal("expected error for invalid URL")
	}
}

func TestDialContextClosesConnOnErrorReply(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()

	go func() {
		br := bufio.NewReader(c2)
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		_, _ = c2.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"))
	}()

	tc := &closeTrackConn{Conn: c1}
	d, err := NewDialer("http://proxy.example.com:80?path=/ws", &staticDialer{conn: tc})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.DialContext(context.Background(), "tcp", "target:443"); err == nil {
		t.Fatal("expected error on 403 reply")
	}
	if !tc.closed.Load() {
		t.Fatal("underlying conn was leaked on non-101 httpupgrade reply")
	}
}
