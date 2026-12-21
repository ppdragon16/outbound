package proto

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/shadowsocks_stream"
)

type spyParentDialer struct {
	protocol.StatelessDialer
	listenCalled bool
}

func (d *spyParentDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return net.Dial("udp", addr)
}

func (d *spyParentDialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	d.listenCalled = true
	return nil, errors.New("SSR ListenPacket must not bypass proxy")
}

func TestSSRProtoListenPacketTunnelsThroughProxy(t *testing.T) {
	proxyServer, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyServer.Close()

	parent := &spyParentDialer{}
	ssDialer, err := shadowsocks_stream.NewDialer(parent, protocol.Header{
		ProxyAddress: proxyServer.LocalAddr().String(),
		Cipher:       "aes-128-cfb",
		Password:     "test-ssr-pass",
	})
	if err != nil {
		t.Fatal(err)
	}
	ssrDialer := &Dialer{
		NextDialer: ssDialer,
		Protocol:   "origin",
	}

	pc, err := ssrDialer.ListenPacket(context.Background(), "1.1.1.1:53")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()
	if parent.listenCalled {
		t.Fatalf("SSR ListenPacket bypassed proxy and called direct ListenPacket")
	}

	apPC, ok := pc.(interface {
		WriteToAddrPort([]byte, netip.AddrPort) (int, error)
	})
	if !ok {
		t.Fatalf("SSR ListenPacket conn %T does not implement WriteToAddrPort", pc)
	}
	payload := []byte("ssr-udp-payload")
	if _, err := apPC.WriteToAddrPort(payload, netip.MustParseAddrPort("1.1.1.1:53")); err != nil {
		t.Fatalf("WriteToAddrPort: %v", err)
	}
	buf := make([]byte, 512)
	n, _, err := proxyServer.ReadFrom(buf)
	if err != nil {
		t.Fatalf("proxyServer ReadFrom: %v", err)
	}
	if n <= len(payload) || bytes.Contains(buf[:n], payload) {
		t.Fatalf("expected encrypted SSR UDP datagram at proxy server, got %d bytes", n)
	}
}
