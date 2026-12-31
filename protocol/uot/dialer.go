package uot

import (
	"context"
	"net"

	"github.com/daeuniverse/outbound/netproxy"
)

// Dialer wraps a netproxy.Dialer so UDP traffic is tunneled over TCP streams
// using the sing-UoT v2 protocol.
type Dialer struct {
	netproxy.Dialer
}

// WrapDialer returns a dialer that routes DialContext("udp", ...) and
// ListenPacket through d using sing-UoT v2 over TCP.
func WrapDialer(d netproxy.Dialer) netproxy.Dialer {
	return &Dialer{Dialer: d}
}

// Unwrap returns the underlying dialer.
func (d *Dialer) Unwrap() netproxy.Dialer {
	return d.Dialer
}

func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network == "udp" {
		tcpConn, err := d.Dialer.DialContext(ctx, "tcp", MagicAddressWithPort)
		if err != nil {
			return nil, err
		}
		return NewConn(tcpConn, true, addr), nil
	}
	return d.Dialer.DialContext(ctx, network, addr)
}

func (d *Dialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	tcpConn, err := d.Dialer.DialContext(ctx, "tcp", MagicAddressWithPort)
	if err != nil {
		return nil, err
	}
	return NewConn(tcpConn, false, addr), nil
}
