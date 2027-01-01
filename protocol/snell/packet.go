package snell

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/pool"
)

// packetConn adapts a Snell UDP-over-TCP session to net.PacketConn with
// AddrPort fast paths matching netproxy.BindPacketConn. Outbound frames use
// pooled buffers because passing a stack slice through recordWriter escapes.
type packetConn struct {
	s         *snellSession
	closeOnce sync.Once
	closeErr  error
}

func newPacketConn(s *snellSession) *packetConn {
	return &packetConn{s: s}
}

func (c *packetConn) WriteToAddrPort(b []byte, ap netip.AddrPort) (int, error) {
	if !ap.IsValid() || ap.Port() == 0 {
		return 0, errInvalidUDPAddr
	}
	addr := ap.Addr().Unmap()
	var hdrLen int
	if addr.Is4() {
		hdrLen = 1 + 2 + net.IPv4len + 2
	} else {
		hdrLen = 1 + 2 + net.IPv6len + 2
	}
	totalLen := hdrLen + len(b)
	if totalLen > c.s.w.maxPacketPayload() {
		return 0, errPayloadTooLarge
	}

	pooled := pool.GetBuffer(totalLen)
	defer pool.PutBuffer(pooled)
	pkt := pooled[:totalLen]
	pkt[0] = UDPCommandForward
	pkt[1] = 0x00
	if addr.Is4() {
		pkt[2] = UDPAddrIPv4
		ip4 := addr.As4()
		copy(pkt[3:7], ip4[:])
		binary.BigEndian.PutUint16(pkt[7:9], ap.Port())
	} else {
		pkt[2] = UDPAddrIPv6
		ip16 := addr.As16()
		copy(pkt[3:19], ip16[:])
		binary.BigEndian.PutUint16(pkt[19:21], ap.Port())
	}
	copy(pkt[hdrLen:], b)
	if err := c.s.writePacket(pkt); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *packetConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if ua, ok := addr.(*net.UDPAddr); ok && ua != nil {
		if ap := ua.AddrPort(); ap.IsValid() {
			return c.WriteToAddrPort(b, ap)
		}
	}
	if addr == nil {
		return 0, errInvalidUDPAddr
	}
	host, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return 0, errInvalidUDPAddr
	}
	if ip, perr := netip.ParseAddr(host); perr == nil {
		p, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || p == 0 {
			return 0, errInvalidUDPAddr
		}
		return c.WriteToAddrPort(b, netip.AddrPortFrom(ip.Unmap(), uint16(p)))
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p == 0 || len(host) == 0 || len(host) > 255 {
		return 0, errInvalidUDPAddr
	}
	hdrLen := 1 + 1 + len(host) + 2
	totalLen := hdrLen + len(b)
	if totalLen > c.s.w.maxPacketPayload() {
		return 0, errPayloadTooLarge
	}

	pooled := pool.GetBuffer(totalLen)
	defer pool.PutBuffer(pooled)
	pkt := pooled[:totalLen]
	pkt[0] = UDPCommandForward
	pkt[1] = byte(len(host))
	copy(pkt[2:], host)
	binary.BigEndian.PutUint16(pkt[2+len(host):hdrLen], uint16(p))
	copy(pkt[hdrLen:], b)
	if err := c.s.writePacket(pkt); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *packetConn) ReadFromAddrPort(b []byte) (int, netip.AddrPort, error) {
	if !c.s.lockRead() {
		return 0, netip.AddrPort{}, net.ErrClosed
	}
	defer c.s.unlockRead()
	for {
		var rec []byte
		if len(c.s.rBuf) > 0 {
			rec = c.s.rBuf
			c.s.rBuf = nil
		} else {
			var err error
			rec, err = c.s.r.readRecord()
			if err != nil {
				if errors.Is(err, errZeroChunk) {
					return 0, netip.AddrPort{}, io.EOF
				}
				return 0, netip.AddrPort{}, err
			}
		}
		if len(rec) < 1 {
			return 0, netip.AddrPort{}, errInvalidUDPFrame
		}
		switch rec[0] {
		case UDPAddrIPv4:
			if len(rec) < 1+net.IPv4len+2 {
				return 0, netip.AddrPort{}, errInvalidUDPFrame
			}
			var ip4 [4]byte
			copy(ip4[:], rec[1:5])
			port := binary.BigEndian.Uint16(rec[5:7])
			n := copy(b, rec[7:])
			c.s.r.releaseLargeBuf()
			return n, netip.AddrPortFrom(netip.AddrFrom4(ip4), port), nil
		case UDPAddrIPv6:
			if len(rec) < 1+net.IPv6len+2 {
				return 0, netip.AddrPort{}, errInvalidUDPFrame
			}
			var ip16 [16]byte
			copy(ip16[:], rec[1:17])
			port := binary.BigEndian.Uint16(rec[17:19])
			n := copy(b, rec[19:])
			c.s.r.releaseLargeBuf()
			return n, netip.AddrPortFrom(netip.AddrFrom16(ip16).Unmap(), port), nil
		default:
			// Match Surge / sing-snell: silently ignore UDP responses with unknown atyp.
			continue
		}
	}
}

func (c *packetConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, ap, err := c.ReadFromAddrPort(b)
	if err != nil {
		return n, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

func (c *packetConn) Close() error {
	c.closeOnce.Do(func() {
		c.closeErr = c.s.close()
	})
	return c.closeErr
}

func (c *packetConn) LocalAddr() net.Addr                { return c.s.conn.LocalAddr() }
func (c *packetConn) SetDeadline(t time.Time) error      { return c.s.conn.SetDeadline(t) }
func (c *packetConn) SetReadDeadline(t time.Time) error  { return c.s.conn.SetReadDeadline(t) }
func (c *packetConn) SetWriteDeadline(t time.Time) error { return c.s.conn.SetWriteDeadline(t) }
