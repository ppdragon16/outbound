package vless

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/vmess"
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
	defer c.unlockUDPRead()
	if c.metadata.IsPacketAddr() {
		return c.readPacketAddrLocked(p)
	}
	n, err = c.readUDPLocked(p)
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	// FIXME: a compromise on Symmetric NAT
	return n, c.cachedProxyAddrIpIP, nil
}

func (c *Conn) readPacketAddrLocked(p []byte) (int, netip.AddrPort, error) {
	r := c.getUDPReaderLocked()
	if err := c.ensureReadHeaderFromLocked(r); err != nil {
		return 0, netip.AddrPort{}, err
	}
	if _, err := io.ReadFull(r, c.readLenBuf[:]); err != nil {
		return 0, netip.AddrPort{}, err
	}
	frameLen := int(binary.BigEndian.Uint16(c.readLenBuf[:]))
	if frameLen < 1 {
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(errors.New("vless: empty packetaddr frame"))
	}
	if _, err := io.ReadFull(r, c.pktAddrBuf[:1]); err != nil {
		return 0, netip.AddrPort{}, err
	}
	addrTyp := vmess.ParsePacketAddrType(c.pktAddrBuf[0])
	addrLen := vmess.PacketAddrLength(addrTyp)
	if addrLen == 0 || frameLen < addrLen {
		if frameLen > 1 {
			if _, derr := io.CopyN(io.Discard, r, int64(frameLen-1)); derr != nil {
				return 0, netip.AddrPort{}, derr
			}
		}
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(errors.New("vless: invalid packetaddr header"))
	}
	if _, err := io.ReadFull(r, c.pktAddrBuf[1:addrLen]); err != nil {
		return 0, netip.AddrPort{}, err
	}
	_, ap, err := vmess.ExtractPacketAddr(c.pktAddrBuf[:addrLen])
	if err != nil {
		if rem := frameLen - addrLen; rem > 0 {
			if _, derr := io.CopyN(io.Discard, r, int64(rem)); derr != nil {
				return 0, netip.AddrPort{}, derr
			}
		}
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(err)
	}
	if ap.Addr().Is4In6() {
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	payloadLen := frameLen - addrLen
	if len(p) < payloadLen {
		if _, derr := io.CopyN(io.Discard, r, int64(payloadLen)); derr != nil {
			return 0, netip.AddrPort{}, derr
		}
		return 0, ap, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	n, err := io.ReadFull(r, p[:payloadLen])
	return n, ap, err
}

func (c *Conn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	if c.metadata.IsPacketAddr() {
		ap, err := protocol.ToAddrPort(addr)
		if err != nil {
			return 0, err
		}
		return c.WriteToAddrPort(p, ap)
	}
	// Non-Vision VLESS UDP carries the destination in the initial VLESS
	// request header; the per-packet address is unused, so domain-addressed
	// BindPacketConn writes work without parsing an IP AddrPort.
	return c.WriteToAddrPort(p, netip.AddrPort{})
}

func (c *Conn) WriteToAddrPort(p []byte, ap netip.AddrPort) (n int, err error) {
	if c.metadata.IsPacketAddr() {
		addr := ap.Addr().Unmap()
		if !addr.IsValid() {
			return 0, netproxy.DatagramDropped(errors.New("vless: invalid UDP destination address"))
		}
		ap = netip.AddrPortFrom(addr, ap.Port())
		addrLen := vmess.AddrPortToPacketAddrLength(ap)
		frameLen := addrLen + len(p)
		if frameLen > math.MaxUint16 {
			return 0, netproxy.DatagramDropped(io.ErrShortBuffer)
		}
		c.writeMutex.Lock()
		defer c.writeMutex.Unlock()
		if c.closed.Load() {
			return 0, net.ErrClosed
		}
		buf := pool.GetBuffer(2 + frameLen)
		defer pool.PutBuffer(buf)
		binary.BigEndian.PutUint16(buf[:2], uint16(frameLen))
		vmess.PutPacketAddrFromAddrPort(buf[2:2+addrLen], ap)
		copy(buf[2+addrLen:], p)
		if _, err = c.write(buf); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	c.writeMutex.Lock()
	defer c.writeMutex.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	return c.writeUDPLocked(p)
}
