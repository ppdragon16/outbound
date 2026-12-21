package shadowsocks_stream

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/infra/socks"
)

// UdpConn the struct that override the netproxy.Conn methods
type UdpConn struct {
	PacketConn
	cipher      *ciphers.StreamCipher
	defaultAddr socks.Addr
	proxyAddr   string
}

func NewUdpConn(c PacketConn, cipher *ciphers.StreamCipher, defaultAddr socks.Addr, proxyAddr string) *UdpConn {
	return &UdpConn{
		PacketConn:  c,
		cipher:      cipher,
		defaultAddr: defaultAddr,
		proxyAddr:   proxyAddr,
	}
}

func (c *UdpConn) Cipher() *ciphers.StreamCipher {
	return c.cipher
}

func (c *UdpConn) LocalAddr() net.Addr {
	return netproxy.NewAddr("udp", c.proxyAddr)
}

func (c *UdpConn) RemoteAddr() net.Addr {
	return netproxy.NewAddr("udp", c.proxyAddr)
}

func (c *UdpConn) ReadFrom(b []byte) (n int, from netip.AddrPort, err error) {
	n, _, err = c.PacketConn.ReadFrom(b)
	if err != nil {
		return n, netip.AddrPort{}, err
	}

	if n < c.cipher.InfoIVLen() {
		return 0, netip.AddrPort{}, fmt.Errorf("packet too short")
	}
	dec, err := c.cipher.NewDecryptor(b[:c.cipher.InfoIVLen()])
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	data := b[c.cipher.InfoIVLen():n]
	dec.XORKeyStream(data, data)

	addr := socks.SplitAddr(data)
	if addr == nil {
		return 0, netip.AddrPort{}, fmt.Errorf("no addr present")
	}

	from, err = netip.ParseAddrPort(addr.String())
	if err != nil {
		return 0, netip.AddrPort{}, fmt.Errorf("bad addr: %w", err)
	}

	n = copy(b, data[len(addr):])

	return n, from, nil
}

func (c *UdpConn) writeTo(p []byte, addr socks.Addr) (n int, err error) {
	infoIvLen := c.cipher.InfoIVLen()
	buf := pool.GetBuffer(infoIvLen + len(addr) + len(p))
	defer pool.PutBuffer(buf)
	enc, err := c.cipher.NewEncryptor(buf)
	if err != nil {
		return 0, err
	}
	copy(buf[infoIvLen:], addr)
	copy(buf[infoIvLen+len(addr):], p)
	enc.XORKeyStream(buf[infoIvLen:], buf[infoIvLen:])
	if _, err = c.PacketConn.WriteTo(buf, c.proxyAddr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *UdpConn) WriteTo(p []byte, to string) (n int, err error) {
	addr, err := socks.ParseAddr(to)
	if err != nil {
		return 0, err
	}
	return c.writeTo(p, addr)
}

func (c *UdpConn) Write(b []byte) (n int, err error) {
	if len(c.defaultAddr) == 0 {
		return 0, fmt.Errorf("shadowsocks_stream: default target address is empty")
	}
	return c.writeTo(b, c.defaultAddr)
}

func (c *UdpConn) WriteTransport(p []byte) (n int, err error) {
	infoIvLen := c.cipher.InfoIVLen()
	buf := pool.GetBuffer(infoIvLen + len(p))
	defer pool.PutBuffer(buf)
	enc, err := c.cipher.NewEncryptor(buf)
	if err != nil {
		return 0, err
	}
	copy(buf[infoIvLen:], p)
	enc.XORKeyStream(buf[infoIvLen:], buf[infoIvLen:])
	if _, err = c.PacketConn.WriteTo(buf, c.proxyAddr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *UdpConn) Read(b []byte) (n int, err error) {
	n, _, err = c.ReadFrom(b)
	return n, err
}

func (c *UdpConn) ReadTransport(b []byte) (n int, err error) {

	n, _, err = c.PacketConn.ReadFrom(b)
	if err != nil {
		return n, err
	}

	if n < c.cipher.InfoIVLen() {
		return 0, fmt.Errorf("packet too short")
	}
	dec, err := c.cipher.NewDecryptor(b[:c.cipher.InfoIVLen()])
	if err != nil {
		return 0, err
	}
	data := b[c.cipher.InfoIVLen():n]
	dec.XORKeyStream(data, data)

	n = copy(b, data)

	return n, err
}

type UdpTransportConn struct {
	*UdpConn
}

func (c *UdpTransportConn) WriteTo(p []byte, to string) (n int, err error) {
	return c.UdpConn.WriteTransport(p)
}

func (c *UdpTransportConn) Write(b []byte) (n int, err error) {
	return c.UdpConn.WriteTransport(b)
}

func (c *UdpTransportConn) Read(b []byte) (n int, err error) {
	return c.UdpConn.ReadTransport(b)
}

func (c *UdpTransportConn) ReadFrom(b []byte) (n int, from netip.AddrPort, err error) {
	n, err = c.UdpConn.ReadTransport(b)
	return n, netip.AddrPort{}, err
}

// connPacketAdapter adapts a connected UDP net.Conn (bound to the proxy server)
// to the package-local PacketConn interface without triggering EISCONN on WriteTo.
type connPacketAdapter struct {
	net.Conn
}

func (a *connPacketAdapter) ReadFrom(p []byte) (int, netip.AddrPort, error) {
	n, err := a.Conn.Read(p)
	return n, netip.AddrPort{}, err
}

func (a *connPacketAdapter) WriteTo(p []byte, _ string) (int, error) {
	return a.Conn.Write(p)
}

// netPacketConn adapts *UdpConn to standard net.PacketConn and
// netproxy.AddrPortPacketConn so ListenPacket tunnels encrypted UDP through
// the Shadowsocks stream proxy instead of bypassing it directly.
type netPacketConn struct {
	*UdpConn
}

func (c *netPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, ap, err := c.UdpConn.ReadFrom(p)
	if err != nil {
		return n, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

func (c *netPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, fmt.Errorf("shadowsocks_stream: nil destination address")
	}
	return c.UdpConn.WriteTo(p, addr.String())
}

func (c *netPacketConn) ReadFromAddrPort(p []byte) (int, netip.AddrPort, error) {
	return c.UdpConn.ReadFrom(p)
}

func (c *netPacketConn) WriteToAddrPort(p []byte, ap netip.AddrPort) (int, error) {
	if !ap.IsValid() {
		return 0, fmt.Errorf("shadowsocks_stream: invalid destination address")
	}
	return c.UdpConn.WriteTo(p, ap.String())
}
