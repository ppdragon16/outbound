package shadowsocks_stream

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/daeuniverse/outbound/protocol"
)

type spyUDPParentDialer struct {
	protocol.StatelessDialer
	dialedNetwork   string
	dialedAddr      string
	listenCalled    bool
	underlyingProxy net.PacketConn
}

func (d *spyUDPParentDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.dialedNetwork = network
	d.dialedAddr = addr
	return net.Dial("udp", addr)
}

func (d *spyUDPParentDialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	d.listenCalled = true
	return nil, errors.New("ListenPacket must not bypass proxy")
}

func TestShadowsocksStreamUDPAndListenPacket(t *testing.T) {
	proxyServer, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyServer.Close()

	parent := &spyUDPParentDialer{underlyingProxy: proxyServer}
	d, err := NewDialer(parent, protocol.Header{
		ProxyAddress: proxyServer.LocalAddr().String(),
		Cipher:       "aes-128-cfb",
		Password:     "test-password",
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("DialContext udp does not panic on *net.UDPConn", func(t *testing.T) {
		conn, err := d.DialContext(context.Background(), "udp", "8.8.8.8:53")
		if err != nil {
			t.Fatalf("DialContext udp: %v", err)
		}
		defer conn.Close()

		payload := []byte("hello-ss-stream-udp")
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("Write: %v", err)
		}
		buf := make([]byte, 512)
		n, _, err := proxyServer.ReadFrom(buf)
		if err != nil {
			t.Fatalf("proxyServer ReadFrom: %v", err)
		}
		if n <= len(payload) || bytes.Contains(buf[:n], payload) {
			t.Fatalf("expected encrypted payload at proxy server, got %d bytes", n)
		}
	})

	t.Run("ListenPacket tunnels through proxy instead of direct bypass", func(t *testing.T) {
		pc, err := d.ListenPacket(context.Background(), "8.8.8.8:53")
		if err != nil {
			t.Fatalf("ListenPacket: %v", err)
		}
		defer pc.Close()
		if parent.listenCalled {
			t.Fatalf("ListenPacket leaked to ParentDialer.ListenPacket")
		}
		apPC, ok := pc.(interface {
			WriteToAddrPort([]byte, netip.AddrPort) (int, error)
		})
		if !ok {
			t.Fatalf("ListenPacket conn %T does not implement WriteToAddrPort", pc)
		}

		payload := []byte("dns-query-via-proxy")
		if _, err := apPC.WriteToAddrPort(payload, netip.MustParseAddrPort("8.8.8.8:53")); err != nil {
			t.Fatalf("WriteToAddrPort: %v", err)
		}
		buf := make([]byte, 512)
		n, _, err := proxyServer.ReadFrom(buf)
		if err != nil {
			t.Fatalf("proxyServer ReadFrom: %v", err)
		}
		if n <= len(payload) || bytes.Contains(buf[:n], payload) {
			t.Fatalf("expected encrypted UDP datagram at proxy server, got %d bytes", n)
		}
	})
}
