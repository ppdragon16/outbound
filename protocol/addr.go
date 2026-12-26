package protocol

import (
	"errors"
	"net"
	"net/netip"
)

// ToAddrPort converts a net.Addr to a netip.AddrPort without allocating on
// common address types (*net.UDPAddr, *net.TCPAddr, or types exposing AddrPort).
func ToAddrPort(addr net.Addr) (netip.AddrPort, error) {
	if addr == nil {
		return netip.AddrPort{}, errors.New("nil address")
	}
	switch v := addr.(type) {
	case *net.UDPAddr:
		return v.AddrPort(), nil
	case *net.TCPAddr:
		return v.AddrPort(), nil
	case interface{ AddrPort() netip.AddrPort }:
		if ap := v.AddrPort(); ap.IsValid() {
			return ap, nil
		}
	}
	return netip.ParseAddrPort(addr.String())
}
