package proto

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/infra/socks"
	"github.com/daeuniverse/outbound/protocol/shadowsocks_stream"
)

type Dialer struct {
	NextDialer    netproxy.Dialer
	Protocol      string
	ProtocolParam string
	ObfsOverhead  int
	protocolData  interface{}
}

func (d *Dialer) Alive() bool {
	return d.NextDialer.Alive()
}

func (d *Dialer) Connect() error {
	return d.NextDialer.Connect()
}

func (d *Dialer) Disconnect() error {
	return d.NextDialer.Disconnect()
}

func (d *Dialer) ListenPacket(ctx context.Context, address string) (net.PacketConn, error) {
	var addr socks.Addr
	if address != "" {
		if parsed, err := socks.ParseAddr(address); err == nil {
			addr = parsed
		}
	}
	nextDialer, ok := d.NextDialer.(*shadowsocks_stream.Dialer)
	if !ok {
		return nil, fmt.Errorf("unsupported inner dialer: %T", d.NextDialer)
	}
	c, err := nextDialer.DialUdpTransport(ctx, "udp")
	if err != nil {
		return nil, err
	}
	proto, err := d.protocolFromInnerConn(c, addr)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	pc, err := NewPacketConn(c, proto, address)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return &netPacketConn{PacketConn: pc}, nil
}

func (d *Dialer) protocolFromInnerConn(conn interface{}, addr socks.Addr) (proto IProtocol, err error) {
	proto = NewProtocol(d.Protocol)
	if proto == nil {
		return nil, errors.New("unsupported protocol type: " + d.Protocol)
	}
	proto.SetData(proto.GetData())
	switch c := conn.(type) {
	case interface{ Cipher() *ciphers.StreamCipher }:
		iv, err := c.Cipher().InitEncrypt()
		if err != nil {
			return nil, err
		}
		key := c.Cipher().Key()
		if key == nil {
			return nil, fmt.Errorf("ss conn did not init Key")
		}
		proto.InitWithServerInfo(&ServerInfo{
			Param:    d.ProtocolParam,
			TcpMss:   1460,
			IV:       iv,
			Key:      key,
			AddrLen:  len(addr),
			Overhead: proto.GetOverhead() + d.ObfsOverhead,
		})
		return proto, nil
	default:
		return nil, fmt.Errorf("unsupported conn: %T", conn)
	}
}

func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	magicNetwork, err := shadowsocks_stream.ParseMagicNetwork(network)
	if err != nil {
		return nil, err
	}
	switch magicNetwork.Network {
	case "tcp":
		addr, err := socks.ParseAddr(address)
		if err != nil {
			return nil, err
		}

		switch nextDialer := d.NextDialer.(type) {
		case *shadowsocks_stream.Dialer:
			transportConn, err := nextDialer.DialTcpTransport(ctx, network)
			if err != nil {
				return nil, err
			}
			proto, err := d.protocolFromInnerConn(transportConn, addr)
			if err != nil {
				_ = transportConn.Close()
				return nil, err
			}
			conn, err := NewConn(transportConn, proto)
			if err != nil {
				_ = transportConn.Close()
				return nil, err
			}
			if _, err = conn.Write(addr); err != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("failed to write target: %w", err)
			}
			return conn, nil
		default:
			return nil, fmt.Errorf("unsupported next dialer: %T", d.NextDialer)
		}
	case "udp":
		addr, err := socks.ParseAddr(address)
		if err != nil {
			return nil, err
		}

		switch nextDialer := d.NextDialer.(type) {
		case *shadowsocks_stream.Dialer:
			c, err := nextDialer.DialUdpTransport(ctx, network)
			if err != nil {
				return nil, err
			}

			proto, err := d.protocolFromInnerConn(c, addr)
			if err != nil {
				_ = c.Close()
				return nil, err
			}

			pc, err := NewPacketConn(c, proto, address)
			if err != nil {
				_ = c.Close()
				return nil, err
			}
			return pc, nil
		default:
			return nil, fmt.Errorf("unsupported inner dialer: %T", nextDialer)
		}
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}
