package masque

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
)

type trackingPacketConn struct {
	net.PacketConn
	closed atomic.Bool
	once   sync.Once
}

func (c *trackingPacketConn) Close() error {
	var err error
	c.once.Do(func() {
		c.closed.Store(true)
		err = c.PacketConn.Close()
	})
	return err
}

type trackingParentDialer struct {
	listenCalls     atomic.Int32
	disconnectCalls atomic.Int32
	alive           atomic.Bool

	mu    sync.Mutex
	conns []*trackingPacketConn
}

func newTrackingParentDialer() *trackingParentDialer {
	p := &trackingParentDialer{}
	p.alive.Store(true)
	return p
}

func (p *trackingParentDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("unexpected DialContext on parent")
}

func (p *trackingParentDialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	p.listenCalls.Add(1)
	raw, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		return nil, err
	}
	tc := &trackingPacketConn{PacketConn: raw}
	p.mu.Lock()
	p.conns = append(p.conns, tc)
	p.mu.Unlock()
	return tc, nil
}

func (p *trackingParentDialer) Connect() error { return nil }

func (p *trackingParentDialer) Disconnect() error {
	p.disconnectCalls.Add(1)
	p.alive.Store(false)
	return nil
}

func (p *trackingParentDialer) Alive() bool { return p.alive.Load() }

var _ netproxy.Dialer = (*trackingParentDialer)(nil)

func TestDialerUsesParentListenPacketAndDisconnectClosesClient(t *testing.T) {
	proxyAddr := startEchoProxy(t)
	parent := newTrackingParentDialer()

	d, err := NewDialer(parent, proxyAddr, "masque.test", true, false, false, 0, "", false, 0)
	if err != nil {
		t.Fatal(err)
	}

	conn, err := d.DialContext(context.Background(), "tcp", "echo.example.com:7")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	if _, err := conn.Write([]byte("via-parent")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("via-parent"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "via-parent" {
		t.Fatalf("got %q, want %q", got, "via-parent")
	}
	_ = conn.Close()

	if parent.listenCalls.Load() == 0 {
		t.Fatal("masque Dialer bypassed ParentDialer.ListenPacket")
	}
	if !d.Alive() {
		t.Fatal("Dialer should report Alive before Disconnect")
	}

	if err := d.Disconnect(); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	if d.Alive() {
		t.Fatal("Dialer should report !Alive after Disconnect")
	}
	if parent.disconnectCalls.Load() != 1 {
		t.Fatalf("parent.Disconnect calls = %d, want 1", parent.disconnectCalls.Load())
	}

	parent.mu.Lock()
	conns := append([]*trackingPacketConn(nil), parent.conns...)
	parent.mu.Unlock()
	if len(conns) == 0 {
		t.Fatal("expected at least one PacketConn allocated via parent")
	}
	for i, tc := range conns {
		if !tc.closed.Load() {
			t.Fatalf("parent PacketConn[%d] was not closed on Disconnect", i)
		}
	}

	if _, err := d.DialContext(context.Background(), "tcp", "echo.example.com:7"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("post-Disconnect DialContext err = %v, want net.ErrClosed", err)
	}
}

func TestDialerDisconnectWithNilParentDoesNotPanic(t *testing.T) {
	d, err := NewDialer(nil, "127.0.0.1:443", "masque.test", true, false, false, 0, "", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Alive() {
		t.Fatal("Dialer with nil parent should report Alive before Disconnect")
	}
	if err := d.Disconnect(); err != nil {
		t.Fatalf("Disconnect with nil parent: %v", err)
	}
	if d.Alive() {
		t.Fatal("Dialer with nil parent should report !Alive after Disconnect")
	}
}
