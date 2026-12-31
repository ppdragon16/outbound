// Package uot implements the sing-UoT (UDP-over-TCP) v2 protocol.
package uot

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/socks5"
)

const (
	Version              = 2
	MagicAddress         = "sp.v2.udp-over-tcp.arpa"
	MagicAddressWithPort = "sp.v2.udp-over-tcp.arpa:0"

	// UoT v2 per-packet AddrParser address families (sing/common/uot/protocol.go).
	atypIPv4   = 0x00
	atypIPv6   = 0x01
	atypDomain = 0x02

	// SOCKS5 address families used in the initial UoT v2 Request header
	// (sing/common/metadata.SocksaddrSerializer).
	socksATypIPv4   = 0x01
	socksATypDomain = 0x03
	socksATypIPv6   = 0x04
)

// ConnectRequestLen returns the wire length of a connected (isConnect=1) UoT v2
// request header for ap (excluding any trailing datagram length/payload).
func ConnectRequestLen(ap netip.AddrPort) int {
	if ap.Addr().Unmap().Is4() {
		return 1 + 1 + 4 + 2
	}
	return 1 + 1 + 16 + 2
}

// PutConnectRequest encodes a connected (isConnect=1) UoT v2 request header
// ([1][SOCKS5_ATYP][IP][PORT]) into dst and returns the number of bytes written.
// Callers must ensure dst has at least ConnectRequestLen(ap) bytes and ap is valid.
func PutConnectRequest(dst []byte, ap netip.AddrPort) int {
	addr := ap.Addr().Unmap()
	dst[0] = 1
	if addr.Is4() {
		dst[1] = socksATypIPv4
		ip4 := addr.As4()
		copy(dst[2:6], ip4[:])
		binary.BigEndian.PutUint16(dst[6:8], ap.Port())
		return 8
	}
	dst[1] = socksATypIPv6
	ip16 := addr.As16()
	copy(dst[2:18], ip16[:])
	binary.BigEndian.PutUint16(dst[18:20], ap.Port())
	return 20
}

func uotAddrLen(addr netip.Addr) int {
	if addr.Is4() {
		return 1 + 4 + 2
	}
	return 1 + 16 + 2
}

func putUoTAddr(dst []byte, addr netip.Addr, port uint16) int {
	if addr.Is4() {
		dst[0] = atypIPv4
		ip4 := addr.As4()
		copy(dst[1:5], ip4[:])
		binary.BigEndian.PutUint16(dst[5:7], port)
		return 7
	}
	dst[0] = atypIPv6
	ip16 := addr.As16()
	copy(dst[1:17], ip16[:])
	binary.BigEndian.PutUint16(dst[17:19], port)
	return 19
}

func encodeRequestHeader(dst []byte, isConnect bool, dest string) int {
	var isConnByte byte
	if isConnect {
		isConnByte = 1
	}
	if dest == "" {
		dst[0] = isConnByte
		return 1 + putZeroSocksAddr(dst[1:])
	}
	info, err := socks5.ParseAddressInfo(dest)
	if err != nil {
		dst[0] = isConnByte
		return 1 + putZeroSocksAddr(dst[1:])
	}
	switch info.Type {
	case socks5.AddressTypeIPv4, socks5.AddressTypeIPv6:
		n := PutConnectRequest(dst, netip.AddrPortFrom(info.IP, info.Port))
		dst[0] = isConnByte
		return n
	case socks5.AddressTypeDomain:
		if len(info.Hostname) > 255 {
			dst[0] = isConnByte
			return 1 + putZeroSocksAddr(dst[1:])
		}
		dst[0] = isConnByte
		dst[1] = socksATypDomain
		dst[2] = byte(len(info.Hostname))
		n := copy(dst[3:], info.Hostname)
		binary.BigEndian.PutUint16(dst[3+n:], info.Port)
		return 3 + n + 2
	default:
		dst[0] = isConnByte
		return 1 + putZeroSocksAddr(dst[1:])
	}
}

func putZeroSocksAddr(dst []byte) int {
	dst[0] = socksATypIPv4
	clear(dst[1:7])
	return 7
}

// Conn adapts a stream net.Conn into a sing-UoT v2 net.PacketConn / net.Conn.
// When isConnect is true, all packets share the initial destination and use
// 2-byte length-prefixed framing. When false, every packet carries a UoT v2
// AddrParser address header.
type Conn struct {
	net.Conn
	isConnect bool
	dest      string
	destAP    netip.AddrPort // immutable after NewConn

	writeMu        sync.Mutex
	requestWritten bool
	writeBroken    bool
	writeErr       error

	readMu        sync.Mutex
	readDestAP    netip.AddrPort // guarded by readMu; caches resolved domain dest for connected reads
	readDestTried bool           // guarded by readMu; avoids repeated DNS stalls on unresolvable dest
	readScratch [28]byte       // embedded to avoid per-packet stack escape through io.ReadFull
	reader      *iout.AdaptiveReader
	readClosed  atomic.Bool
	closeOnce   sync.Once
	closeErr    error

	domainCache sync.Map
}

// NewConn wraps conn in a lazy sing-UoT v2 connection. The request header is
// coalesced with the first datagram written.
func NewConn(conn net.Conn, isConnect bool, dest string) *Conn {
	c := &Conn{
		Conn:      conn,
		isConnect: isConnect,
		dest:      dest,
	}
	if dest != "" {
		if ap, err := netip.ParseAddrPort(dest); err == nil {
			c.destAP = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
			c.readDestAP = c.destAP
		}
	}
	return c
}

func (c *Conn) getReaderLocked() *iout.AdaptiveReader {
	if c.reader == nil {
		c.reader = iout.NewAdaptiveReader(c.Conn)
	}
	return c.reader
}

func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		c.readClosed.Store(true)
		c.closeErr = c.Conn.Close()
		if c.readMu.TryLock() {
			if c.reader != nil {
				c.reader.Release()
				c.reader = nil
			}
			c.readMu.Unlock()
		}
	})
	return c.closeErr
}

func (c *Conn) Read(p []byte) (int, error) {
	n, _, err := c.readFromAddrPort(p, false)
	return n, err
}

func (c *Conn) resolveDest() (netip.AddrPort, error) {
	if c.destAP.IsValid() {
		return c.destAP, nil
	}
	info, err := socks5.ParseAddressInfo(c.dest)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if info.Type != socks5.AddressTypeDomain {
		return netip.AddrPortFrom(info.IP.Unmap(), info.Port), nil
	}
	m := protocol.Metadata{
		Type:     protocol.MetadataTypeDomain,
		Hostname: info.Hostname,
		Port:     info.Port,
	}
	ap, err := m.DomainIpMapping(&c.domainCache)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if ap.Addr().Is4In6() {
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return ap, nil
}

func (c *Conn) Write(p []byte) (int, error) {
	if c.isConnect || c.destAP.IsValid() {
		return c.WriteToAddrPort(p, c.destAP)
	}
	ap, err := c.resolveDest()
	if err != nil {
		return 0, err
	}
	return c.WriteToAddrPort(p, ap)
}

func (c *Conn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, ap, err := c.ReadFromAddrPort(p)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

func (c *Conn) ReadFromAddrPort(p []byte) (int, netip.AddrPort, error) {
	return c.readFromAddrPort(p, true)
}

func (c *Conn) readFromAddrPort(p []byte, needAddr bool) (int, netip.AddrPort, error) {
	c.readMu.Lock()
	defer func() {
		if c.readClosed.Load() && c.reader != nil {
			c.reader.Release()
			c.reader = nil
		}
		c.readMu.Unlock()
		if c.readClosed.Load() {
			c.readMu.Lock()
			if c.reader != nil {
				c.reader.Release()
				c.reader = nil
			}
			c.readMu.Unlock()
		}
	}()

	r := c.getReaderLocked()
	var ap netip.AddrPort
	var mapErr error
	if c.isConnect {
		ap = c.readDestAP
		if needAddr && !ap.IsValid() && !c.readDestTried && c.dest != "" {
			c.readDestTried = true
			if resolved, err := c.resolveDest(); err == nil {
				ap = resolved
				c.readDestAP = resolved
			}
		}
	} else {
		var err error
		ap, mapErr, err = c.readAddrLocked(r)
		if err != nil {
			return 0, netip.AddrPort{}, err
		}
	}

	lenBuf := c.readScratch[:2]
	if _, err := io.ReadFull(r, lenBuf); err != nil {
		return 0, netip.AddrPort{}, err
	}
	length := int(binary.BigEndian.Uint16(lenBuf))
	if mapErr != nil {
		if _, derr := io.CopyN(io.Discard, r, int64(length)); derr != nil {
			return 0, netip.AddrPort{}, derr
		}
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(mapErr)
	}
	if length > len(p) {
		if _, derr := io.CopyN(io.Discard, r, int64(length)); derr != nil {
			return 0, netip.AddrPort{}, derr
		}
		return 0, ap, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	n, err := io.ReadFull(r, p[:length])
	return n, ap, err
}

func (c *Conn) readAddrLocked(r io.Reader) (netip.AddrPort, error, error) {
	if _, err := io.ReadFull(r, c.readScratch[:1]); err != nil {
		return netip.AddrPort{}, nil, err
	}
	switch c.readScratch[0] {
	case atypIPv4:
		if _, err := io.ReadFull(r, c.readScratch[1:7]); err != nil {
			return netip.AddrPort{}, nil, err
		}
		ip := netip.AddrFrom4(*(*[4]byte)(c.readScratch[1:5]))
		port := binary.BigEndian.Uint16(c.readScratch[5:7])
		return netip.AddrPortFrom(ip, port), nil, nil
	case atypIPv6:
		if _, err := io.ReadFull(r, c.readScratch[1:19]); err != nil {
			return netip.AddrPort{}, nil, err
		}
		ip := netip.AddrFrom16(*(*[16]byte)(c.readScratch[1:17])).Unmap()
		port := binary.BigEndian.Uint16(c.readScratch[17:19])
		return netip.AddrPortFrom(ip, port), nil, nil
	case atypDomain:
		if _, err := io.ReadFull(r, c.readScratch[1:2]); err != nil {
			return netip.AddrPort{}, nil, err
		}
		dlen := int(c.readScratch[1])
		if dlen == 0 {
			return netip.AddrPort{}, nil, errors.New("uot: empty domain name")
		}
		buf := pool.GetBuffer(dlen + 2)
		defer pool.PutBuffer(buf)
		if _, err := io.ReadFull(r, buf); err != nil {
			return netip.AddrPort{}, nil, err
		}
		host := string(buf[:dlen])
		port := binary.BigEndian.Uint16(buf[dlen : dlen+2])
		m := protocol.Metadata{
			Type:     protocol.MetadataTypeDomain,
			Hostname: host,
			Port:     port,
		}
		ap, err := m.DomainIpMapping(&c.domainCache)
		if err != nil {
			return netip.AddrPort{}, err, nil
		}
		if ap.Addr().Is4In6() {
			ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		}
		return ap, nil, nil
	default:
		return netip.AddrPort{}, nil, fmt.Errorf("uot: unsupported address type: %#x", c.readScratch[0])
	}
}

func (c *Conn) WriteTo(p []byte, addr net.Addr) (int, error) {
	ap, err := protocol.ToAddrPort(addr)
	if err != nil {
		return 0, err
	}
	return c.WriteToAddrPort(p, ap)
}

func (c *Conn) WriteToAddrPort(p []byte, ap netip.AddrPort) (int, error) {
	if len(p) > math.MaxUint16 {
		return 0, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	var addr netip.Addr
	addrLen := 0
	if !c.isConnect {
		addr = ap.Addr().Unmap()
		if !addr.IsValid() {
			return 0, netproxy.DatagramDropped(errors.New("uot: invalid destination address"))
		}
		addrLen = uotAddrLen(addr)
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeBroken {
		return 0, c.writeErr
	}

	if !c.requestWritten {
		return c.writeFirstPacketLocked(p, addr, ap.Port(), addrLen)
	}

	totalLen := addrLen + 2 + len(p)
	buf := pool.GetBuffer(totalLen)
	defer pool.PutBuffer(buf)

	off := 0
	if addrLen > 0 {
		off = putUoTAddr(buf, addr, ap.Port())
	}
	binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(p)))
	copy(buf[off+2:], p)

	return c.writeBufLocked(buf, len(p))
}

// writeFirstPacketLocked keeps the 265-byte request header stack scratch off
// the steady-state WriteToAddrPort frame.
func (c *Conn) writeFirstPacketLocked(p []byte, addr netip.Addr, port uint16, addrLen int) (int, error) {
	var reqStack [265]byte
	var reqLen int
	if c.isConnect && c.destAP.IsValid() {
		reqLen = PutConnectRequest(reqStack[:], c.destAP)
	} else {
		reqLen = encodeRequestHeader(reqStack[:], c.isConnect, c.dest)
	}
	totalLen := reqLen + addrLen + 2 + len(p)
	buf := pool.GetBuffer(totalLen)
	defer pool.PutBuffer(buf)

	off := copy(buf, reqStack[:reqLen])
	if addrLen > 0 {
		off += putUoTAddr(buf[off:], addr, port)
	}
	binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(p)))
	copy(buf[off+2:], p)

	return c.writeBufLocked(buf, len(p))
}

func (c *Conn) writeBufLocked(buf []byte, payloadLen int) (int, error) {
	written, err := iout.WriteFull(c.Conn, buf)
	if err != nil {
		if written > 0 {
			c.writeBroken = true
			c.writeErr = err
		}
		return 0, err
	}
	c.requestWritten = true
	return payloadLen, nil
}
