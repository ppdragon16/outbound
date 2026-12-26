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
		if v == nil {
			return netip.AddrPort{}, errors.New("nil UDP address")
		}
		if ap := v.AddrPort(); ap.IsValid() {
			return ap, nil
		}
		return netip.AddrPort{}, errors.New("invalid UDP address")
	case *net.TCPAddr:
		if v == nil {
			return netip.AddrPort{}, errors.New("nil TCP address")
		}
		if ap := v.AddrPort(); ap.IsValid() {
			return ap, nil
		}
		return netip.AddrPort{}, errors.New("invalid TCP address")
	case interface{ AddrPort() netip.AddrPort }:
		if ap := v.AddrPort(); ap.IsValid() {
			return ap, nil
		}
	}
	return netip.ParseAddrPort(addr.String())
}
