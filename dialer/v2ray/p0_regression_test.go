package v2ray

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/vless"
)

type pipeParentDialer struct {
	serverConn net.Conn
	clientConn net.Conn
}

func (p *pipeParentDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return p.clientConn, nil
}
func (p *pipeParentDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, netproxy.UnsupportedTunnelTypeError
}
func (p *pipeParentDialer) Connect() error    { return nil }
func (p *pipeParentDialer) Disconnect() error { return nil }
func (p *pipeParentDialer) Alive() bool       { return true }

// TestV2RayShadowTLSWrapsTransportDialer verifies that enabling ShadowTLS on a
// V2Ray link actually wraps the transport dialer `d` (previously line 127
// assigned the wrapped dialer to `nextDialer`, silently skipping ShadowTLS).
func TestV2RayShadowTLSWrapsTransportDialer(t *testing.T) {
	// Ensure VLESS protocol is registered.
	_ = vless.NewDialer

	v := &V2Ray{
		Protocol: "vless",
		Add:      "127.0.0.1",
		Port:     "443",
		ID:       "00000000-0000-0000-0000-000000000000",
		Net:      "tcp",
		Stls:     "3",
		StlsPass: "secret-stls-pass",
		StlsSni:  "example.com",
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	parent := &pipeParentDialer{clientConn: c1, serverConn: c2}
	d, err := v.Dialer(&dialer.ExtraOption{}, parent)
	if err != nil {
		t.Fatalf("V2Ray.Dialer: %v", err)
	}

	// Read the very first record emitted on the parent TCP connection.
	// If ShadowTLS is active, it initiates a TLS ClientHello (record type 0x16,
	// version 0x03 ...). If ShadowTLS was skipped, VLESS writes version 0x00.
	firstBytesCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 5)
		_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := c2.Read(buf)
		firstBytesCh <- buf[:n]
		_ = c2.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "target.example.com:80")
	if err == nil {
		// VLESS delays writing until Write() if ShadowTLS was skipped; trigger a write.
		_, _ = conn.Write([]byte("hello"))
		_ = conn.Close()
	}

	first := <-firstBytesCh
	if len(first) < 2 || first[0] != 0x16 || first[1] != 0x03 {
		t.Fatalf("parent conn received %x, want TLS ClientHello (0x16 0x03 ...) from ShadowTLS layer", first)
	}
}
