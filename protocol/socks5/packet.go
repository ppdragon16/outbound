// Modified from https://github.com/nadoo/glider/tree/v0.16.2

package socks5

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
)

// PktConn .
type PktConn struct {
	net.Conn
	ctrlConn net.Conn // tcp control conn
}

// NewPktConn returns a PktConn, the writeAddr must be *net.UDPAddr or *net.UnixAddr.
func NewPktConn(c net.Conn, ctrlConn net.Conn) *PktConn {
	pc := &PktConn{
		Conn:     c,
		ctrlConn: ctrlConn,
	}

	go func() {
		var buf [1]byte
		defer ctrlConn.Close()
		for {
			_, err := ctrlConn.Read(buf[:])
			if err, ok := err.(net.Error); ok && err.Timeout() {
				continue
			}
			pc.Conn.Close()
			// log.F("[socks5] dialudp udp associate end")
			return
		}
	}()

	return pc
}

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

func (pc *PktConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	ap, err := ToAddrPort(addr)
	if err != nil {
		return 0, err
	}
	return pc.WriteToAddrPort(b, ap)
}

func (pc *PktConn) ReadFrom(b []byte) (n int, addr net.Addr, err error) {
	var ap netip.AddrPort
	n, ap, err = pc.ReadFromAddrPort(b)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

// maxUDPWireSize covers the full 16-bit length a UDP underlay can deliver.
const maxUDPWireSize = 1<<16 - 1

func (pc *PktConn) ReadFromAddrPort(b []byte) (int, netip.AddrPort, error) {
	if len(b) < 22 {
		return 0, netip.AddrPort{}, errors.New("buffer too small")
	}

	// Receive the whole datagram before parsing. The underlay may silently
	// truncate an oversized reply to len(wire), and a cut SOCKS UDP header still
	// parses. Sizing wire to len(b)+23 (max 22B IPv6 SOCKS5 header + len(b)
	// payload + 1 sentinel byte) guarantees len(payload) > len(b) whenever the
	// reply exceeds len(b), while avoiding a 64 KiB pool checkout on every small
	// UDP datagram.
	wire := b
	if len(b) < maxUDPWireSize {
		need := min(len(b)+23, maxUDPWireSize)
		wire = pool.GetBuffer(need)
		defer pool.PutBuffer(wire)
	}
	n, err := pc.Conn.Read(wire)
	if err != nil {
		return 0, netip.AddrPort{}, err
	}

	// Every failure below consumed the datagram from the socket and leaves the
	// session usable, so each one carries the datagram-dropped contract: the
	// consumer drops this one datagram instead of retiring the endpoint an
	// untyped error would imply. (Port of olicesx/outbound 7f939b6.)
	//
	// RSV 2 + FRAG 1 + ATYP 1 + MIN_ADDR 4 + PORT 2
	if n < 10 {
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(errors.New("packet too short"))
	}

	// FRAG != 0 marks one fragment of a datagram we never reassembled: its
	// payload is not self-contained, so drop it instead of delivering a
	// partial datagram as if it were whole.
	wire = wire[:n]
	if wire[2] != 0 {
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(errors.New("fragmented SOCKS UDP datagrams are not supported"))
	}

	atyp := wire[3]
	var addr netip.Addr
	var portOffset int

	switch atyp {
	case 0x01: // IPv4
		var ip [4]byte
		copy(ip[:], wire[4:8])
		addr = netip.AddrFrom4(ip)
		portOffset = 8
	case 0x04: // IPv6
		if n < 22 {
			return 0, netip.AddrPort{}, netproxy.DatagramDropped(errors.New("packet too short"))
		}
		var ip [16]byte
		copy(ip[:], wire[4:20])
		addr = netip.AddrFrom16(ip)
		portOffset = 20
	case 0x03: // Domain
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(errors.New("domain address not supported in fast path"))
	default:
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(errors.New("unknown address type"))
	}

	port := binary.BigEndian.Uint16(wire[portOffset : portOffset+2])
	ap := netip.AddrPortFrom(addr, port)

	dataOffset := portOffset + 2
	if n < dataOffset {
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(errors.New("invalid packet structure"))
	}
	payload := wire[dataOffset:n]
	if len(payload) > len(b) {
		// The datagram was consumed, so the next read sees the next one: only
		// this reply is lost, and the caller drops it instead of relaying a
		// truncated payload.
		return 0, ap, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	return copy(b, payload), ap, nil
}

func (pc *PktConn) WriteToAddrPort(b []byte, ap netip.AddrPort) (int, error) {
	addr := ap.Addr().Unmap()
	if !addr.IsValid() {
		return 0, errors.New("socks5: invalid destination address")
	}
	isIPv6 := addr.Is6()

	// SOCKS5 UDP Header Length
	// RSV(2) + FRAG(1) + ATYP(1) + ADDR(4/16) + PORT(2)
	addrLen := 4
	atyp := byte(0x01) // IPv4
	if isIPv6 {
		addrLen = 16
		atyp = byte(0x04) // IPv6
	}
	tgtLen := 1 + addrLen + 2

	buf := pool.GetBuffer(3 + tgtLen + len(b))
	defer pool.PutBuffer(buf)

	// Header
	buf[0], buf[1], buf[2] = 0, 0, 0 // RSV, FRAG
	buf[3] = atyp

	// IP + PORT (use As4/As16 stack arrays to avoid AsSlice heap escape)
	if isIPv6 {
		ip16 := addr.As16()
		copy(buf[4:], ip16[:])
	} else {
		ip4 := addr.As4()
		copy(buf[4:], ip4[:])
	}
	binary.BigEndian.PutUint16(buf[4+addrLen:], ap.Port())

	// Payload
	copy(buf[3+tgtLen:], b)

	n, err := pc.Conn.Write(buf)
	// A short write with a nil error means the transport truncated the
	// datagram; reporting (0, nil) would tell the caller the packet was sent
	// while nothing usable left the socket.
	if err == nil && n != len(buf) {
		err = io.ErrShortWrite
	}
	return max(0, min(n, len(buf))-3-tgtLen), err
}

// Close .
func (pc *PktConn) Close() error {
	return errors.Join(pc.ctrlConn.Close(), pc.Conn.Close())
}
