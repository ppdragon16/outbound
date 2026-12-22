package shadowsocks_stream

import (
	"fmt"
	"io"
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
	ivLen := c.cipher.InfoIVLen()
	wireSize := min(max(len(b)+ivLen+socks.MaxAddrLen+1, 2048), 65535)
	wireBuf := pool.GetBuffer(wireSize)
	defer pool.PutBuffer(wireBuf)

	n, _, err = c.PacketConn.ReadFrom(wireBuf)
	if err != nil {
		return 0, netip.AddrPort{}, err
	}

	if n < ivLen {
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(fmt.Errorf("packet too short"))
	}
	dec, err := c.cipher.NewDecryptor(wireBuf[:ivLen])
	if err != nil {
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(err)
	}
	data := wireBuf[ivLen:n]
	dec.XORKeyStream(data, data)

	addrLen, from, err := socks.SplitAddrPort(data)
	if err != nil {
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(err)
	}

	payload := data[addrLen:]
	if len(payload) > len(b) {
		return 0, from, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	n = copy(b, payload)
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

// InfoIVLen returns the stream cipher IV length needed for in-place transport writes.
func (c *UdpConn) InfoIVLen() int {
	return c.cipher.InfoIVLen()
}

// WriteTransportInPlace encrypts buf[ivLen:] in place (writing the random IV
// into buf[:ivLen]) and sends buf as a single UDP datagram, avoiding an extra
// pooled buffer and payload copy when the caller already owns the headroom.
func (c *UdpConn) WriteTransportInPlace(buf []byte, ivLen int) error {
	wantIV := c.cipher.InfoIVLen()
	if ivLen != wantIV || len(buf) < wantIV {
		return fmt.Errorf("shadowsocks_stream: invalid in-place buffer (len=%d, ivLen=%d, wantIV=%d)", len(buf), ivLen, wantIV)
	}
	enc, err := c.cipher.NewEncryptor(buf[:wantIV])
	if err != nil {
		return err
	}
	enc.XORKeyStream(buf[wantIV:], buf[wantIV:])
	_, err = c.PacketConn.WriteTo(buf, c.proxyAddr)
	return err
}

func (c *UdpConn) WriteTransport(p []byte) (n int, err error) {
	infoIvLen := c.cipher.InfoIVLen()
	buf := pool.GetBuffer(infoIvLen + len(p))
	defer pool.PutBuffer(buf)
	copy(buf[infoIvLen:], p)
	if err = c.WriteTransportInPlace(buf, infoIvLen); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *UdpConn) Read(b []byte) (n int, err error) {
	n, _, err = c.ReadFrom(b)
	return n, err
}

// ReadTransportInPlace reads one UDP datagram into wireBuf, decrypts it in
// place, and returns the plaintext slice aliasing wireBuf[ivLen:n].
func (c *UdpConn) ReadTransportInPlace(wireBuf []byte) ([]byte, error) {
	ivLen := c.cipher.InfoIVLen()
	n, _, err := c.PacketConn.ReadFrom(wireBuf)
	if err != nil {
		return nil, err
	}
	if n < ivLen {
		return nil, netproxy.DatagramDropped(fmt.Errorf("packet too short"))
	}
	dec, err := c.cipher.NewDecryptor(wireBuf[:ivLen])
	if err != nil {
		return nil, netproxy.DatagramDropped(err)
	}
	data := wireBuf[ivLen:n]
	dec.XORKeyStream(data, data)
	return data, nil
}

func (c *UdpConn) ReadTransport(b []byte) (n int, err error) {
	ivLen := c.cipher.InfoIVLen()
	wireSize := min(len(b)+ivLen+1, 65535)
	wireBuf := pool.GetBuffer(wireSize)
	defer pool.PutBuffer(wireBuf)

	data, err := c.ReadTransportInPlace(wireBuf)
	if err != nil {
		return 0, err
	}
	if len(data) > len(b) {
		return 0, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	n = copy(b, data)
	return n, nil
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
	var addrBuf [1 + net.IPv6len + 2]byte
	addr := socks.AppendAddrPort(addrBuf[:0], ap)
	return c.UdpConn.writeTo(p, socks.Addr(addr))
}
