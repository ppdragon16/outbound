package vless

import (
	"net"
	"net/netip"
)

func (c *Conn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, ap, err := c.ReadFromAddrPort(p)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

func (c *Conn) ReadFromAddrPort(p []byte) (n int, addr netip.AddrPort, err error) {
	c.readMutex.Lock()
	defer c.readMutex.Unlock()
	n, err = c.readUDPLocked(p)
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	// FIXME: a compromise on Symmetric NAT
	return n, c.cachedProxyAddrIpIP, nil
}

func (c *Conn) WriteTo(p []byte, _ net.Addr) (n int, err error) {
	// Non-Vision VLESS UDP carries the destination in the initial VLESS
	// request header; the per-packet address is unused, so domain-addressed
	// BindPacketConn writes work without parsing an IP AddrPort.
	return c.WriteToAddrPort(p, netip.AddrPort{})
}

func (c *Conn) WriteToAddrPort(p []byte, _ netip.AddrPort) (n int, err error) {
	c.writeMutex.Lock()
	defer c.writeMutex.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	return c.writeUDPLocked(p)
}
