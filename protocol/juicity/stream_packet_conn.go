package juicity

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
)

type PacketConn struct {
	*Conn
	domainIpMapping sync.Map

	// writeScratch is an association-private serialization buffer, grown to
	// the largest frame written and released on Close, so the UDP send path
	// avoids a shared-pool Get/Put round trip per datagram. Guarded by
	// writeMu (the release in Close included: returning the buffer to the
	// pool while a writer still holds it would let an unrelated pooled user
	// receive memory that is being written).
	writeScratch []byte
	closed       bool
	writeBroken  bool
	writeErr     error
	writeMu      sync.Mutex
	readMu       sync.Mutex
	// lenBuf and metaBuf avoid per-datagram pool round-trips in ReadFromAddrPort.
	lenBuf  [2]byte
	metaBuf [maxMetadataLen]byte
}

func (c *PacketConn) Write(b []byte) (int, error) {
	if c.Conn.Metadata.CachedAddr.IsValid() {
		return c.WriteToAddrPort(b, netip.AddrPortFrom(c.Conn.Metadata.CachedAddr, c.Conn.Metadata.Port))
	}
	if c.Conn.Metadata.Type != protocol.MetadataTypeDomain && common.CouldBeIP(c.Conn.Metadata.Hostname) {
		if ip, err := netip.ParseAddr(c.Conn.Metadata.Hostname); err == nil {
			return c.WriteToAddrPort(b, netip.AddrPortFrom(ip, c.Conn.Metadata.Port))
		}
	}
	if c.Conn.Metadata.Hostname == "" {
		return 0, errors.New("juicity: invalid destination address")
	}
	if len(b) > math.MaxUint16 {
		return 0, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	metadata := Metadata{
		Metadata: protocol.Metadata{
			Type:     protocol.MetadataTypeDomain,
			Hostname: c.Conn.Metadata.Hostname,
			Port:     c.Conn.Metadata.Port,
			IsClient: true,
		},
		Network: "udp",
	}
	return c.writeMetadata(metadata, b)
}

func (c *PacketConn) Read(b []byte) (n int, err error) {
	n, _, err = c.ReadFromAddrPort(b)
	return n, err
}

// ReadFrom implements net.PacketConn. Thin wrapper around ReadFromAddrPort.
func (c *PacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, ap, err := c.ReadFromAddrPort(p)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

// WriteTo implements net.PacketConn. Thin wrapper around WriteToAddrPort.
func (c *PacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	ap, err := protocol.ToAddrPort(addr)
	if err != nil {
		return 0, err
	}
	return c.WriteToAddrPort(p, ap)
}

// ReadFromAddrPort reads a packet and returns the source address as netip.AddrPort.
func (c *PacketConn) ReadFromAddrPort(p []byte) (n int, ap netip.AddrPort, err error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	m := Metadata{}
	if _, err = m.UnpackBuf(c.Conn, c.metaBuf[:]); err != nil {
		return 0, netip.AddrPort{}, err
	}
	var mapErr error
	if m.CachedAddr.IsValid() {
		// Fast path: IP metadata types have the addr already parsed from
		// raw bytes during Unpack, avoiding net.IP.String() allocation and
		// the subsequent netip.ParseAddr(Hostname) round-trip.
		ap = netip.AddrPortFrom(m.CachedAddr, m.Port)
	} else {
		ap, mapErr = m.DomainIpMapping(&c.domainIpMapping)
	}

	if _, err = io.ReadFull(c.Conn, c.lenBuf[:]); err != nil {
		return 0, netip.AddrPort{}, err
	}
	length := int(binary.BigEndian.Uint16(c.lenBuf[:]))
	if mapErr != nil {
		// Drain the datagram payload so the stream remains frame-aligned for
		// subsequent packets, and report a non-fatal datagram drop.
		if _, err = io.CopyN(io.Discard, c.Conn, int64(length)); err != nil {
			return 0, netip.AddrPort{}, err
		}
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(fmt.Errorf("ReadFrom AddrPort: %w", mapErr))
	}
	if length <= len(p) {
		if n, err = io.ReadFull(c.Conn, p[:length]); err != nil {
			return 0, netip.AddrPort{}, err
		}
		return n, ap, nil
	}
	// Drain the oversized datagram to keep stream framing aligned and signal a
	// non-fatal drop rather than silently delivering a truncated payload.
	if _, err = io.CopyN(io.Discard, c.Conn, int64(length)); err != nil {
		return 0, netip.AddrPort{}, err
	}
	return 0, ap, netproxy.DatagramDropped(io.ErrShortBuffer)
}

// WriteToAddrPort writes a packet to the given netip.AddrPort.
func (c *PacketConn) WriteToAddrPort(p []byte, ap netip.AddrPort) (n int, err error) {
	if len(p) > math.MaxUint16 {
		return 0, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	addr := ap.Addr().Unmap()
	if !addr.IsValid() {
		return 0, errors.New("juicity: invalid destination address")
	}
	metadata := Metadata{
		Metadata: protocol.Metadata{
			Type:       protocol.MetadataTypeIPv4,
			CachedAddr: addr,
			Port:       ap.Port(),
			IsClient:   true,
		},
		Network: "udp",
	}
	if addr.Is6() {
		metadata.Type = protocol.MetadataTypeIPv6
	}
	return c.writeMetadata(metadata, p)
}

func (c *PacketConn) writeMetadata(metadata Metadata, p []byte) (int, error) {
	need := metadata.Len() + 2 + len(p)
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	if c.writeBroken {
		return 0, c.writeErr
	}
	if len(c.writeScratch) < need {
		if c.writeScratch != nil {
			pool.PutBuffer(c.writeScratch)
		}
		buf := pool.GetBuffer(need)
		c.writeScratch = buf[:cap(buf)]
	}
	buf := SealUDP(metadata, c.writeScratch, p)
	written, err := iout.WriteFull(c.Conn, buf)
	if err != nil {
		if written > 0 {
			c.writeBroken = true
			c.writeErr = err
		}
		return 0, err
	}
	return len(p), nil
}

func (c *PacketConn) Close() error {
	// Close the underlying QUIC stream first so any WriteToAddrPort parked
	// inside c.Conn.Write while holding c.writeMu unblocks immediately.
	err := c.Conn.Close()
	c.writeMu.Lock()
	c.closed = true
	if c.writeScratch != nil {
		pool.PutBuffer(c.writeScratch)
		c.writeScratch = nil
	}
	c.writeMu.Unlock()
	return err
}

// LocalAddr implements net.PacketConn.
func (c *PacketConn) LocalAddr() net.Addr {
	return c.Conn.LocalAddr()
}

// SetDeadline implements net.PacketConn.
func (c *PacketConn) SetDeadline(t time.Time) error {
	return c.Conn.SetDeadline(t)
}

// SetReadDeadline implements net.PacketConn.
func (c *PacketConn) SetReadDeadline(t time.Time) error {
	return c.Conn.SetReadDeadline(t)
}

// SetWriteDeadline implements net.PacketConn.
func (c *PacketConn) SetWriteDeadline(t time.Time) error {
	return c.Conn.SetWriteDeadline(t)
}

func SealUDP(metadata Metadata, dst []byte, data []byte) []byte {
	n := metadata.Len()
	// copy first to allow overlap
	copy(dst[n+2:], data)
	metadata.PackTo(dst)
	binary.BigEndian.PutUint16(dst[n:], uint16(len(data)))
	return dst[:n+2+len(data)]
}
