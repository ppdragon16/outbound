package http

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
)

type trackingConn struct {
	net.Conn
	closed           atomic.Bool
	mu               sync.Mutex
	readDeadlineLog  []time.Time
	writeDeadlineLog []time.Time
}

func (c *trackingConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func (c *trackingConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadlineLog = append(c.readDeadlineLog, t)
	c.mu.Unlock()
	return c.Conn.SetReadDeadline(t)
}

func (c *trackingConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadlineLog = append(c.writeDeadlineLog, t)
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

func startAcceptingConnectProxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break
					}
				}
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
				buf := make([]byte, 128)
				for {
					if _, err := br.Read(buf); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestConnCloseClosesUnderlayAndFinishShakeFuncsCleared(t *testing.T) {
	proxyAddr := startAcceptingConnectProxy(t)
	raw, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	tc := &trackingConn{Conn: raw}
	c := NewConn(&bannerProxyDialer{conn: tc}, &HttpProxy{Addr: proxyAddr}, "example.com:443", "tcp")

	// LocalAddr/RemoteAddr before handshake must not panic.
	if c.LocalAddr() == nil || c.RemoteAddr() == nil {
		t.Fatal("LocalAddr/RemoteAddr before handshake returned nil")
	}

	// Queue a pre-handshake read deadline, then trigger handshake via Write.
	queuedDeadline := time.Now().Add(5 * time.Second).Truncate(time.Millisecond)
	if err := c.SetReadDeadline(queuedDeadline); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	if _, err := c.Write([]byte("first")); err != nil {
		t.Fatalf("first Write: %v", err)
	}

	// Clear the read deadline, then perform a second Write. Previously
	// finishShakeFuncs was never cleared, so the second Write replayed queuedDeadline.
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("clear SetReadDeadline: %v", err)
	}
	if _, err := c.Write([]byte("second")); err != nil {
		t.Fatalf("second Write: %v", err)
	}

	tc.mu.Lock()
	var queuedHits int
	for _, ts := range tc.readDeadlineLog {
		if ts.Equal(queuedDeadline) {
			queuedHits++
		}
	}
	tc.mu.Unlock()
	if queuedHits != 1 {
		t.Fatalf("pre-handshake read deadline applied %d times, want 1", queuedHits)
	}

	// Close must close the underlying HTTP/1.1 connection (previously a no-op).
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !tc.closed.Load() {
		t.Fatal("Conn.Close did not close underlying HTTP/1.1 connection")
	}
	if _, err := c.Write([]byte("after-close")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after Close = %v, want net.ErrClosed", err)
	}
}

func TestConnCloseBeforeHandshakeUnblocksRead(t *testing.T) {
	c := NewConn(&bannerProxyDialer{}, &HttpProxy{Addr: "proxy.invalid:8080"}, "example.com:443", "tcp")
	readErrCh := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 16))
		readErrCh <- err
	}()
	time.Sleep(20 * time.Millisecond)

	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-readErrCh:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("pre-handshake Read returned %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not unblock pre-handshake Read")
	}
}

type failingDialer struct {
	err     error
	network string
}

func (f *failingDialer) DialContext(_ context.Context, network, _ string) (net.Conn, error) {
	f.network = network
	return nil, f.err
}
func (f *failingDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, netproxy.UnsupportedTunnelTypeError
}
func (f *failingDialer) Connect() error    { return nil }
func (f *failingDialer) Disconnect() error { return nil }
func (f *failingDialer) Alive() bool       { return true }

func TestH2ConnsPoolGetClientConnUsesAddr2SomarkNoPanic(t *testing.T) {
	p := newH2ConnsPool()
	sentinel := errors.New("dial-failed")
	fd := &failingDialer{err: sentinel}

	const addr = "proxy.example.com:443"
	p.registerAddrToDialerMapping(addr, fd)
	p.registerAddrToMagicNetworkMapping(addr, "tcp-custom")

	req, _ := http.NewRequest(http.MethodConnect, "https://"+addr, nil)
	_, err := p.GetClientConn(req, addr)
	if !errors.Is(err, sentinel) {
		t.Fatalf("GetClientConn err = %v, want %v", err, sentinel)
	}
	if fd.network != "tcp-custom" {
		t.Fatalf("GetClientConn dialed network %q, want %q", fd.network, "tcp-custom")
	}
}
