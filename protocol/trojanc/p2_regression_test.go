package trojanc

import (
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/socks5"
)

type pipeParent struct{ conn net.Conn }

func (p *pipeParent) DialContext(context.Context, string, string) (net.Conn, error) {
	return p.conn, nil
}
func (p *pipeParent) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, netproxy.UnsupportedTunnelTypeError
}
func (p *pipeParent) Connect() error    { return nil }
func (p *pipeParent) Disconnect() error { return nil }
func (p *pipeParent) Alive() bool       { return true }

type addrPortPacketConn interface {
	ReadFromAddrPort([]byte) (int, netip.AddrPort, error)
	WriteToAddrPort([]byte, netip.AddrPort) (int, error)
}

func TestListenPacketExposesAddrPortFastPathAndUnmapsIPv4(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	d, err := NewDialer(&pipeParent{conn: c1}, protocol.Header{
		ProxyAddress: "127.0.0.1:443",
		Password:     "pass",
	})
	if err != nil {
		t.Fatal(err)
	}

	pc, err := d.ListenPacket(context.Background(), "8.8.8.8:53")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	apConn, ok := pc.(addrPortPacketConn)
	if !ok {
		t.Fatalf("ListenPacket returned %T, which hides AddrPortPacketConn fast path", pc)
	}

	// Oversized payload must return DatagramDropped instead of truncating uint16.
	var dropped *netproxy.ErrDatagramDropped
	if _, err := apConn.WriteToAddrPort(make([]byte, math.MaxUint16+1), netip.MustParseAddrPort("1.1.1.1:53")); !errors.As(err, &dropped) {
		t.Fatalf("oversize WriteToAddrPort err = %v, want *netproxy.ErrDatagramDropped", err)
	}

	// IPv4-in-IPv6 mapped address must encode as IPv4 (ATYP=1) in Trojan UDP header.
	wireCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 256)
		n, err := c2.Read(buf)
		if err == nil {
			wireCh <- append([]byte(nil), buf[:n]...)
		}
	}()
	rawPC := &PacketConn{Conn: c1}
	mapped := netip.MustParseAddrPort("[::ffff:1.2.3.4]:53")
	if _, err := rawPC.WriteToAddrPort([]byte("hi"), mapped); err != nil {
		t.Fatalf("WriteToAddrPort(mapped): %v", err)
	}
	wire := <-wireCh
	if len(wire) < 13 || socks5.AddressType(wire[0]) != socks5.AddressTypeIPv4 {
		t.Fatalf("mapped IPv4 encoded as ATYP=%d, want IPv4 (%d)", wire[0], socks5.AddressTypeIPv4)
	}
}
