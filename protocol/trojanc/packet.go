package trojanc

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"sync"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/socks5"
)

type PacketConn struct {
	net.Conn
	readMu sync.Mutex
	// Embedded header buffer avoids stack-array escape through io.ReadFull.
	// Max Header: ATYP(1) + IPv6(16) + Port(2) + Len(2) + CRLF(2) = 23 bytes.
	headerStack [32]byte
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

func (c *PacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	ap, err := ToAddrPort(addr)
	if err != nil {
		return 0, err
	}
	return c.WriteToAddrPort(b, ap)
}

// ReadFrom reads a UDP packet according to Trojan UDP format:
// +------+----------+----------+--------+---------+----------+
// | ATYP | DST.ADDR | DST.PORT | Length |  CRLF   | Payload  |
// +------+----------+----------+--------+---------+----------+
// |  1   | Variable |    2     |   2    | X'0D0A' | Variable |
// +------+----------+----------+--------+---------+----------+
func (c *PacketConn) ReadFrom(b []byte) (n int, addr net.Addr, err error) {
	var ap netip.AddrPort
	n, ap, err = c.ReadFromAddrPort(b)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

func (c *PacketConn) ReadFromAddrPort(b []byte) (int, netip.AddrPort, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	// Minimum header length is 11 bytes (IPv4: ATYP(1) + IPv4(4) + Port(2) + Len(2) + CRLF(2)).
	// Read 11 bytes in a single io.ReadFull; IPv6 reads the remaining 12 bytes.
	if _, err := io.ReadFull(c.Conn, c.headerStack[:11]); err != nil {
		return 0, netip.AddrPort{}, err
	}

	var addrLen int
	atyp := c.headerStack[0]
	switch atyp {
	case byte(socks5.AddressTypeIPv4):
		addrLen = 4
	case byte(socks5.AddressTypeIPv6):
		addrLen = 16
		if _, err := io.ReadFull(c.Conn, c.headerStack[11:23]); err != nil {
			return 0, netip.AddrPort{}, err
		}
	default:
		return 0, netip.AddrPort{}, fmt.Errorf("unsupported atyp: %v", atyp)
	}

	headerTail := c.headerStack[1 : 1+addrLen+6]

	// 3. Parse Address and Port (Zero-allocation)
	var addr netip.Addr
	if atyp == byte(socks5.AddressTypeIPv4) {
		addr = netip.AddrFrom4(*(*[4]byte)(headerTail[:4]))
	} else {
		addr = netip.AddrFrom16(*(*[16]byte)(headerTail[:16]))
	}
	port := binary.BigEndian.Uint16(headerTail[addrLen : addrLen+2])
	ap := netip.AddrPortFrom(addr, port)

	// 4. Parse Payload Length and Validate CRLF
	payloadLen := int(binary.BigEndian.Uint16(headerTail[addrLen+2 : addrLen+4]))
	if headerTail[addrLen+4] != 0x0D || headerTail[addrLen+5] != 0x0A {
		return 0, ap, fmt.Errorf("invalid CRLF")
	}

	// 5. Read Payload directly into user buffer
	if len(b) < payloadLen {
		// Drain the payload so the stream stays aligned for the next
		// datagram, then report the drop through the datagram-dropped
		// contract instead of leaving the connection unreadable.
		if _, discardErr := io.CopyN(io.Discard, c.Conn, int64(payloadLen)); discardErr != nil {
			return 0, ap, discardErr
		}
		return 0, ap, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	n, err := io.ReadFull(c.Conn, b[:payloadLen])
	return n, ap, err
}

func (c *PacketConn) WriteToAddrPort(b []byte, ap netip.AddrPort) (int, error) {
	if len(b) > math.MaxUint16 {
		return 0, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	addr := ap.Addr().Unmap()
	if !addr.IsValid() {
		return 0, fmt.Errorf("trojan: invalid destination address")
	}
	isV4 := addr.Is4()

	// 1. Calculate header size accurately
	// IPv4: 1 + 4 + 2 + 2 + 2 = 11
	// IPv6: 1 + 16 + 2 + 2 + 2 = 23
	addrFieldLen := 16
	if isV4 {
		addrFieldLen = 4
	}
	headerLen := 1 + addrFieldLen + 2 + 2 + 2

	totalLen := headerLen + len(b)
	buf := pool.GetBuffer(totalLen)
	defer pool.PutBuffer(buf)

	// 2. Build Header
	if isV4 {
		buf[0] = byte(socks5.AddressTypeIPv4)
		ip4 := addr.As4()
		copy(buf[1:5], ip4[:])
		binary.BigEndian.PutUint16(buf[5:7], ap.Port())
	} else {
		buf[0] = byte(socks5.AddressTypeIPv6)
		ip16 := addr.As16()
		copy(buf[1:17], ip16[:])
		binary.BigEndian.PutUint16(buf[17:19], ap.Port())
	}

	// Payload Length, CRLF, and Payload
	binary.BigEndian.PutUint16(buf[headerLen-4:headerLen-2], uint16(len(b)))
	buf[headerLen-2] = 0x0D
	buf[headerLen-1] = 0x0A
	copy(buf[headerLen:], b)

	// 3. Atomic Write
	_, err := c.Conn.Write(buf[:totalLen])
	if err != nil {
		return 0, err
	}

	return len(b), nil
}
