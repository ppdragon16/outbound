package netproxy

import (
	"net"
	"net/netip"
)

var UnsupportedTunnelTypeError = net.UnknownNetworkError("unsupported tunnel type")

type writeToAddrPortConn interface {
	WriteToAddrPort(b []byte, addr netip.AddrPort) (int, error)
}

type readFromAddrPortConn interface {
	ReadFromAddrPort(b []byte) (int, netip.AddrPort, error)
}

type CloseWriter interface {
	CloseWrite() error
}

// ForwardCloseWrite delivers a half-close to the transport that supports it.
// Callers hold a base net.Conn whose static type has no CloseWrite, so
// capability dispatch must go through this helper: wrappers (coalesce
// conns, obfs layers, protocol conns) implement CloseWrite themselves and
// are matched by the assertion below; conns that cannot half-close keep
// the old silent no-op semantics (nil), matching the ok-form call sites.
func ForwardCloseWrite(c net.Conn) error {
	if c == nil {
		return nil
	}
	if wc, ok := c.(CloseWriter); ok {
		return wc.CloseWrite()
	}
	return nil
}

type CloseWriteConn struct {
	net.Conn
	CloseWriter
}

type BindPacketConn struct {
	net.PacketConn
	Address net.Addr
}

func (c *BindPacketConn) Write(b []byte) (int, error) {
	if ua, ok := c.Address.(*net.UDPAddr); ok && ua != nil {
		if ap := ua.AddrPort(); ap.IsValid() {
			if wc, ok := c.PacketConn.(writeToAddrPortConn); ok {
				return wc.WriteToAddrPort(b, ap)
			}
		}
	}
	return c.WriteTo(b, c.Address)
}

func (c *BindPacketConn) Read(b []byte) (n int, err error) {
	if rc, ok := c.PacketConn.(readFromAddrPortConn); ok {
		n, _, err = rc.ReadFromAddrPort(b)
		return
	}
	n, _, err = c.ReadFrom(b)
	return
}

func (c *BindPacketConn) RemoteAddr() net.Addr {
	return c.Address
}
