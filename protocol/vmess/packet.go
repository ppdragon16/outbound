package vmess

import (
	"errors"
	"net"
	"net/netip"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

func (c *Conn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, ap, err := c.ReadFromAddrPort(p)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

func (c *Conn) ReadFromAddrPort(p []byte) (n int, addr netip.AddrPort, err error) {
	// Fast path decrypts directly into p when p fits the full encrypted chunk
	// (including padding); falls back to a pooled chunk when p is smaller so
	// PacketAddr headers are stripped before checking len(payload) > len(p).
	n, addr, needResolve, err := c.readPacketInto(p)
	if err != nil {
		return 0, addr, err
	}
	if needResolve {
		ap, rerr := c.resolveDialTgtAddrPort()
		if rerr != nil {
			return 0, netip.AddrPort{}, rerr
		}
		return n, ap, nil
	}
	return n, addr, nil
}

func (c *Conn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	if !c.metadata.IsPacketAddr() {
		return c.write(p)
	}
	ap, aErr := protocol.ToAddrPort(addr)
	if aErr != nil {
		return 0, aErr
	}
	return c.WriteToAddrPort(p, ap)
}

func (c *Conn) WriteToAddrPort(p []byte, ap netip.AddrPort) (n int, err error) {
	if c.metadata.IsPacketAddr() {
		addr := ap.Addr().Unmap()
		if !addr.IsValid() {
			return 0, netproxy.DatagramDropped(errors.New("vmess: invalid UDP destination address"))
		}
		ap = netip.AddrPortFrom(addr, ap.Port())
		var prefixBuf [24]byte
		packetAddrLen := AddrPortToPacketAddrLength(ap)
		PutPacketAddrFromAddrPort(prefixBuf[:packetAddrLen], ap)
		return c.writePacketWithPrefix(prefixBuf[:packetAddrLen], p)
	}

	return c.write(p)
}
