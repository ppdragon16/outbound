package proto

import (
	"fmt"
	"io"
	"net"
	"net/netip"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/infra/socks"
	"github.com/daeuniverse/outbound/protocol/shadowsocks_stream"
)

type PacketConn struct {
	shadowsocks_stream.PacketConn
	Protocol IProtocol
	tgt      string
	tgtAddr  socks.Addr
}

func NewPacketConn(c shadowsocks_stream.PacketConn, proto IProtocol, tgt string) (*PacketConn, error) {
	var tgtAddr socks.Addr
	if tgt != "" {
		if parsed, err := socks.ParseAddr(tgt); err == nil {
			tgtAddr = parsed
		}
	}
	return &PacketConn{
		PacketConn: c,
		Protocol:   proto,
		tgt:        tgt,
		tgtAddr:    tgtAddr,
	}, nil
}

func (c *PacketConn) LocalAddr() net.Addr {
	return netproxy.NewAddr("udp", c.tgt)
}

func (c *PacketConn) RemoteAddr() net.Addr {
	return netproxy.NewAddr("udp", c.tgt)
}

func (c *PacketConn) Read(b []byte) (n int, err error) {
	n, _, err = c.ReadFrom(b)
	return n, err
}

func (c *PacketConn) Write(b []byte) (n int, err error) {
	if len(c.tgtAddr) > 0 {
		return c.writeToAddr(b, c.tgtAddr)
	}
	return c.WriteTo(b, c.tgt)
}

// maxSSRUDPOverhead covers SOCKS5 address (<=259B) + auth_chain_a/b UDP
// padding (<=126B) + auth/uid/hmac trailer (8B) + 1B overflow sentinel.
const maxSSRUDPOverhead = socks.MaxAddrLen + 136 + 1

type inPlaceUDPTransport interface {
	InfoIVLen() int
	WriteTransportInPlace(buf []byte, ivLen int) error
	ReadTransportInPlace(wireBuf []byte) ([]byte, error)
}

func (c *PacketConn) ReadFrom(b []byte) (n int, from netip.AddrPort, err error) {
	var rawPlain []byte
	var wireBuf []byte
	if ip, ok := c.PacketConn.(inPlaceUDPTransport); ok {
		ivLen := ip.InfoIVLen()
		wireSize := min(max(len(b)+ivLen+maxSSRUDPOverhead, 2048), 65535)
		wireBuf = pool.GetBuffer(wireSize)
		defer pool.PutBuffer(wireBuf)
		rawPlain, err = ip.ReadTransportInPlace(wireBuf)
		if err != nil {
			return 0, netip.AddrPort{}, err
		}
	} else {
		wireSize := min(max(len(b)+maxSSRUDPOverhead, 2048), 65535)
		wireBuf = pool.GetBuffer(wireSize)
		defer pool.PutBuffer(wireBuf)
		n, err = c.PacketConn.Read(wireBuf)
		if err != nil {
			return 0, netip.AddrPort{}, err
		}
		rawPlain = wireBuf[:n]
	}
	decoded, err := c.Protocol.DecodePkt(rawPlain)
	if err != nil {
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(err)
	}

	addrLen, from, err := socks.SplitAddrPort(decoded)
	if err != nil {
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(err)
	}

	payload := decoded[addrLen:]
	if len(payload) > len(b) {
		return 0, from, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	n = copy(b, payload)
	return n, from, nil
}

func (c *PacketConn) writeToAddr(b []byte, addr []byte) (n int, err error) {
	ip, inPlace := c.PacketConn.(inPlaceUDPTransport)
	ivLen := 0
	if inPlace {
		ivLen = ip.InfoIVLen()
	}
	// Reserve ivLen prefix + 144B tail headroom so EncodePkt (up to 126B
	// random padding + 8B auth/uid/hmac) and WriteTransportInPlace share a
	// single pooled buffer with zero extra copy.
	pb := pool.GetBuffer(ivLen + len(addr) + len(b) + 144)
	defer pool.PutBuffer(pb)
	copy(pb[ivLen:], addr)
	copy(pb[ivLen+len(addr):], b)
	encoded, err := c.Protocol.EncodePkt(pb[ivLen : ivLen+len(addr)+len(b)])
	if err != nil {
		return 0, err
	}
	if inPlace && (len(encoded) == 0 || (len(encoded) <= len(pb)-ivLen && &encoded[0] == &pb[ivLen])) {
		if err = ip.WriteTransportInPlace(pb[:ivLen+len(encoded)], ivLen); err != nil {
			return 0, err
		}
		return len(b), nil
	}
	if _, err = c.PacketConn.Write(encoded); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *PacketConn) WriteTo(b []byte, to string) (n int, err error) {
	var addrBuf [socks.MaxAddrLen]byte
	addr, err := socks.AppendParseAddr(to, addrBuf[:0])
	if err != nil {
		return 0, err
	}
	return c.writeToAddr(b, addr)
}

// netPacketConn adapts *PacketConn to net.PacketConn and
// netproxy.AddrPortPacketConn so SSR ListenPacket tunnels UDP through the
// ShadowsocksR protocol layer rather than leaking plaintext directly.
type netPacketConn struct {
	*PacketConn
}

func (c *netPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, ap, err := c.PacketConn.ReadFrom(p)
	if err != nil {
		return n, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

func (c *netPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, fmt.Errorf("shadowsocksr: nil destination address")
	}
	if ap, err := protocol.ToAddrPort(addr); err == nil {
		return c.WriteToAddrPort(p, ap)
	}
	return c.PacketConn.WriteTo(p, addr.String())
}

func (c *netPacketConn) ReadFromAddrPort(p []byte) (int, netip.AddrPort, error) {
	return c.PacketConn.ReadFrom(p)
}

func (c *netPacketConn) WriteToAddrPort(p []byte, ap netip.AddrPort) (int, error) {
	if !ap.IsValid() {
		return 0, fmt.Errorf("shadowsocksr: invalid destination address")
	}
	var addrBuf [1 + net.IPv6len + 2]byte
	addr := socks.AppendAddrPort(addrBuf[:0], ap)
	return c.PacketConn.writeToAddr(p, addr)
}
