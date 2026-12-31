package netproxy

import (
	"net"
	"net/netip"
	"strings"

	"github.com/daeuniverse/outbound/common"
)

type ProxyAddr struct {
	network string
	address string // can be domain:port or ip:port
}

func NewProxyAddr(network, address string) *ProxyAddr {
	return &ProxyAddr{network, address}
}

func (a *ProxyAddr) Network() string { return a.network }
func (a *ProxyAddr) String() string  { return a.address }

func NewAddr(network, address string) (addr net.Addr) {
	if i := strings.LastIndexByte(address, ':'); i > 0 {
		host := address[:i]
		if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
			host = host[1 : len(host)-1]
		}
		if common.CouldBeIP(host) {
			if addrport, err := netip.ParseAddrPort(address); err == nil {
				switch network {
				case "tcp", "tcp4", "tcp6":
					return net.TCPAddrFromAddrPort(addrport)
				case "udp", "udp4", "udp6":
					return net.UDPAddrFromAddrPort(addrport)
				}
			}
		}
	}
	return NewProxyAddr(network, address)
}
