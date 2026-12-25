package vmess

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
)

func ToAddrPort(addr net.Addr) (netip.AddrPort, error) {
	switch v := addr.(type) {
	case *net.UDPAddr:
		return v.AddrPort(), nil
	case *net.TCPAddr:
		return v.AddrPort(), nil
	default:
		return netip.ParseAddrPort(addr.String())
	}
}

func (c *Conn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, ap, err := c.ReadFromAddrPort(p)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

func (c *Conn) ReadFromAddrPort(p []byte) (n int, addr netip.AddrPort, err error) {
	// Read the entire decrypted chunk atomically under c.readMutex into a pooled
	// buffer, then strip any PacketAddr header BEFORE checking len(p). That way
	// a valid payload that fits in p is never dropped due to the 7-19B header
	// prefix, and an oversized payload is cleanly dropped without desyncing.
	chunk, err := c.readWholeChunkFromPool()
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	defer pool.PutBuffer(chunk)

	if c.metadata.IsPacketAddr() {
		if len(chunk) == 0 {
			return 0, netip.AddrPort{}, netproxy.DatagramDropped(fmt.Errorf("not enough data to read for PacketAddr"))
		}
		addrTyp, address, err := ExtractPacketAddr(chunk)
		if err != nil {
			return 0, netip.AddrPort{}, netproxy.DatagramDropped(err)
		}
		payload := chunk[PacketAddrLength(addrTyp):]
		if len(payload) > len(p) {
			return 0, address, netproxy.DatagramDropped(io.ErrShortBuffer)
		}
		return copy(p, payload), address, nil
	}
	if len(chunk) > len(p) {
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	ap, err := c.resolveDialTgtAddrPort()
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	return copy(p, chunk), ap, nil
}

func (c *Conn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	ap, aErr := ToAddrPort(addr)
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
		packetAddrLen := AddrPortToPacketAddrLength(ap)
		buf := pool.GetBuffer(packetAddrLen + len(p))
		defer pool.PutBuffer(buf)

		PutPacketAddrFromAddrPort(buf, ap)
		copy(buf[packetAddrLen:], p)
		if _, err := c.write(buf); err != nil {
			return 0, err
		}
		return len(p), nil
	}

	return c.write(p)
}
