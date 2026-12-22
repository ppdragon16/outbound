package shadowsocks_stream

import (
	"context"
	"fmt"
	"net"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/infra/socks"
)

func init() {
	protocol.Register("shadowsocks_stream", NewDialer)
}

const (
	TransportMagicAddr = "<TRANSPORT>"
)

type Dialer struct {
	protocol.StatelessDialer
	addr string

	EncryptMethod   string
	EncryptPassword string
	protoCipher     *ciphers.StreamCipher
}

func NewDialer(nextDialer netproxy.Dialer, header protocol.Header) (netproxy.Dialer, error) {
	protoCipher, err := ciphers.NewStreamCipher(header.Cipher, header.Password)
	if err != nil {
		return nil, err
	}
	return &Dialer{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: nextDialer,
		},
		addr:            header.ProxyAddress,
		EncryptMethod:   header.Cipher,
		EncryptPassword: header.Password,
		protoCipher:     protoCipher,
	}, nil
}

func (d *Dialer) newCipher() (*ciphers.StreamCipher, error) {
	if d.protoCipher != nil {
		return d.protoCipher.Clone(), nil
	}
	return ciphers.NewStreamCipher(d.EncryptMethod, d.EncryptPassword)
}

// Addr returns forwarder's address
func (d *Dialer) Addr() string {
	return d.addr
}

func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	magicNetwork, err := ParseMagicNetwork(network)
	if err != nil {
		return nil, err
	}
	switch magicNetwork.Network {
	case "tcp":
		target, err := socks.ParseAddr(addr)
		if err != nil {
			return nil, err
		}

		conn, err := d.DialTcpTransport(ctx, network)
		if err != nil {
			return nil, err
		}

		if _, err := conn.Write(target); err != nil {
			conn.Close()
			return nil, err
		}
		return conn, err
	case "udp":
		var target socks.Addr
		if addr != TransportMagicAddr {
			target, err = socks.ParseAddr(addr)
			if err != nil {
				return nil, err
			}
		}

		ciph, err := d.newCipher()
		if err != nil {
			return nil, err
		}

		c, err := d.ParentDialer.DialContext(ctx, network, d.addr)
		if err != nil {
			return nil, fmt.Errorf("dial to %v error: %w", d.addr, err)
		}
		pc, ok := c.(PacketConn)
		if !ok {
			pc = &connPacketAdapter{Conn: c}
		}
		return NewUdpConn(pc, ciph, target, d.addr), nil
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func (d *Dialer) DialTcpTransport(ctx context.Context, magicNetwork string) (net.Conn, error) {
	ciph, err := d.newCipher()
	if err != nil {
		return nil, err
	}

	c, err := d.ParentDialer.DialContext(ctx, magicNetwork, d.addr)
	if err != nil {
		return nil, fmt.Errorf("dial to %v error: %w", d.addr, err)
	}

	conn := NewTcpConn(c, ciph)

	return conn, err
}

func (d *Dialer) DialUdpTransport(ctx context.Context, magicNetwork string) (PacketConn, error) {
	conn, err := d.DialContext(ctx, magicNetwork, TransportMagicAddr)
	if err != nil {
		return nil, err
	}
	udpConn, ok := conn.(*UdpConn)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("dialed conn is not *UdpConn")
	}
	return &UdpTransportConn{UdpConn: udpConn}, nil
}

func (d *Dialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	conn, err := d.DialContext(ctx, "udp", TransportMagicAddr)
	if err != nil {
		return nil, err
	}
	udpConn, ok := conn.(*UdpConn)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("dialed conn is not *UdpConn")
	}
	return &netPacketConn{UdpConn: udpConn}, nil
}
