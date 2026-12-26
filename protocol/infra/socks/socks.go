// Modified from https://github.com/nadoo/glider/tree/v0.16.2

package socks

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
)

// SOCKS auth type
const (
	AuthNone     = 0
	AuthPassword = 2
)

// SOCKS request commands as defined in RFC 1928 section 4
const (
	CmdError        byte = 0
	CmdConnect      byte = 1
	CmdBind         byte = 2
	CmdUDPAssociate byte = 3
)

var Command = []string{
	"Error",
	"Connect",
	"Bind",
	"UDPAssociate",
}

// SOCKS address types as defined in RFC 1928 section 5
const (
	ATypIP4    = 1
	ATypDomain = 3
	ATypIP6    = 4
)

// MaxAddrLen is the maximum size of SOCKS address in bytes
const MaxAddrLen = 1 + 1 + 255 + 2

// Errors are socks5 errors
var Errors = []error{
	errors.New(""),
	errors.New("general failure"),
	errors.New("connection forbidden"),
	errors.New("network unreachable"),
	errors.New("host unreachable"),
	errors.New("connection refused"),
	errors.New("TTL expired"),
	errors.New("command not supported"),
	errors.New("address type not supported"),
	errors.New("socks5UDPAssociate"),
}

// Addr represents a SOCKS address as defined in RFC 1928 section 5.
type Addr []byte

// String serializes SOCKS address a to string form.
func (a Addr) String() string {
	var host, port string

	switch a[0] { // address type
	case ATypDomain:
		host = string(a[2 : 2+int(a[1])])
		port = strconv.Itoa((int(a[2+int(a[1])]) << 8) | int(a[2+int(a[1])+1]))
	case ATypIP4:
		host = net.IP(a[1 : 1+net.IPv4len]).String()
		port = strconv.Itoa((int(a[1+net.IPv4len]) << 8) | int(a[1+net.IPv4len+1]))
	case ATypIP6:
		host = net.IP(a[1 : 1+net.IPv6len]).String()
		port = strconv.Itoa((int(a[1+net.IPv6len]) << 8) | int(a[1+net.IPv6len+1]))
	}

	return net.JoinHostPort(host, port)
}

// Network returns network name. Implements netip.AddrPort interface.
func (a Addr) Network() string { return "socks" }

// ReadAddr reads just enough bytes from r to get a valid Addr.
func ReadAddr(r io.Reader, buf []byte) (Addr, error) {
	_, err := io.ReadFull(r, buf[:1]) // read 1st byte for address type
	if err != nil {
		return nil, err
	}

	switch buf[0] {
	case ATypDomain:
		_, err = io.ReadFull(r, buf[1:2]) // read 2nd byte for domain length
		if err != nil {
			return nil, err
		}
		_, err = io.ReadFull(r, buf[2:2+int(buf[1])+2])
		return buf[:1+1+int(buf[1])+2], err
	case ATypIP4:
		_, err = io.ReadFull(r, buf[1:1+net.IPv4len+2])
		return buf[:1+net.IPv4len+2], err
	case ATypIP6:
		_, err = io.ReadFull(r, buf[1:1+net.IPv6len+2])
		return buf[:1+net.IPv6len+2], err
	}

	return nil, Errors[8]
}

// SplitAddr slices a SOCKS address from beginning of b. Returns nil if failed.
func SplitAddr(b []byte) Addr {
	addrLen := 1
	if len(b) < addrLen {
		return nil
	}

	switch b[0] {
	case ATypDomain:
		if len(b) < 2 {
			return nil
		}
		addrLen = 1 + 1 + int(b[1]) + 2
	case ATypIP4:
		addrLen = 1 + net.IPv4len + 2
	case ATypIP6:
		addrLen = 1 + net.IPv6len + 2
	default:
		return nil
	}

	if len(b) < addrLen {
		return nil
	}

	return b[:addrLen]
}

// SplitAddrPort parses a leading SOCKS5 IPv4/IPv6 address directly into a
// netip.AddrPort with zero heap allocations. Non-IP (domain) or malformed
// addresses return an error.
func SplitAddrPort(b []byte) (int, netip.AddrPort, error) {
	if len(b) < 1 {
		return 0, netip.AddrPort{}, errors.New("no addr present")
	}
	switch b[0] {
	case ATypIP4:
		const n = 1 + net.IPv4len + 2
		if len(b) < n {
			return 0, netip.AddrPort{}, errors.New("no addr present")
		}
		addr := netip.AddrFrom4([4]byte(b[1:5]))
		port := uint16(b[5])<<8 | uint16(b[6])
		return n, netip.AddrPortFrom(addr, port), nil
	case ATypIP6:
		const n = 1 + net.IPv6len + 2
		if len(b) < n {
			return 0, netip.AddrPort{}, errors.New("no addr present")
		}
		addr := netip.AddrFrom16([16]byte(b[1:17]))
		port := uint16(b[17])<<8 | uint16(b[18])
		return n, netip.AddrPortFrom(addr, port), nil
	case ATypDomain:
		return 0, netip.AddrPort{}, errors.New("bad addr: domain address not allowed for IP AddrPort")
	default:
		return 0, netip.AddrPort{}, errors.New("no addr present")
	}
}

// AppendAddrPort appends an IPv4 or IPv6 netip.AddrPort in SOCKS5 wire format
// into dst without heap allocations.
func AppendAddrPort(dst []byte, ap netip.AddrPort) []byte {
	addr := ap.Addr().Unmap()
	port := ap.Port()
	if addr.Is4() {
		a4 := addr.As4()
		return append(dst, ATypIP4, a4[0], a4[1], a4[2], a4[3], byte(port>>8), byte(port))
	}
	a16 := addr.As16()
	dst = append(dst, ATypIP6)
	dst = append(dst, a16[:]...)
	return append(dst, byte(port>>8), byte(port))
}

// ParseAddr parses the address in string s. Returns nil if failed.
func ParseAddr(s string) (Addr, error) {
	var addr Addr
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return nil, err
	}

	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			addr = make([]byte, 1+net.IPv4len+2)
			addr[0] = ATypIP4
			copy(addr[1:], ip4)
		} else {
			addr = make([]byte, 1+net.IPv6len+2)
			addr[0] = ATypIP6
			copy(addr[1:], ip.To16())
		}
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("address %v is too long", s)
		}
		addr = make([]byte, 1+1+len(host)+2)
		addr[0] = ATypDomain
		addr[1] = byte(len(host))
		copy(addr[2:], host)
	}

	portnum, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}

	addr[len(addr)-2], addr[len(addr)-1] = byte(portnum>>8), byte(portnum)

	return addr, nil
}

// AppendParseAddr parses the address in string s, and append bytes to the given buffer.
func AppendParseAddr(s string, buf []byte) ([]byte, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return buf, err
	}
	if host == "" {
		return buf, fmt.Errorf("empty host in address %q", s)
	}
	// Parse port before mutating buf so an error leaves buf untouched.
	portnum, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return buf, err
	}

	// Parse ip addr.
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.Is4() {
			buf = append(buf, ATypIP4)
			ip4 := addr.As4()
			buf = append(buf, ip4[:]...)
		} else {
			buf = append(buf, ATypIP6)
			ip16 := addr.As16()
			buf = append(buf, ip16[:]...)
		}
	} else {
		// Parse domain.
		if len(host) > 255 {
			return buf, fmt.Errorf("address %v is too long", s)
		}
		buf = append(buf, ATypDomain, byte(len(host)))
		buf = append(buf, host...)
	}

	// Append port (BigEndian).
	buf = append(buf, byte(portnum>>8), byte(portnum))

	return buf, nil
}
