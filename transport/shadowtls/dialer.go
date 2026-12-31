package shadowtls

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

// Dialer composes a ShadowTLS v2/v3 stream on top of the parent dialer.
// Any net.Conn-speaking outbound (shadowsocks, vless, vmess, trojan, anytls, ...)
// can run inside it, hence "middle-layer" combinator.
type Dialer struct {
	protocol.StatelessDialer
	addr string
	cfg  Config
}

// NewDialer returns a ShadowTLS dialer wrapping parent.
func NewDialer(parent netproxy.Dialer, addr string, cfg Config) (*Dialer, error) {
	if parent == nil {
		return nil, errors.New("shadow-tls: nil parent dialer")
	}
	if _, err := validateConfig(cfg); err != nil {
		return nil, err
	}
	if len(cfg.ALPN) > 0 {
		cfg.ALPN = append([]string(nil), cfg.ALPN...)
	}
	return &Dialer{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: parent,
		},
		addr: addr,
		cfg:  cfg,
	}, nil
}

func (s *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp":
		target := s.addr
		if target == "" {
			target = addr
		}
		conn, err := s.ParentDialer.DialContext(ctx, "tcp", target)
		if err != nil {
			return nil, fmt.Errorf("dial proxy: %w", err)
		}
		stream, err := NewConn(ctx, conn, s.cfg)
		if err != nil {
			conn.Close()
			return nil, err
		}
		return stream, nil
	case "udp":
		if s.cfg.PassthroughUdp {
			return s.ParentDialer.DialContext(ctx, network, addr)
		}
		return nil, fmt.Errorf("%w: shadow-tls+%v", netproxy.UnsupportedTunnelTypeError, network)
	default:
		return nil, fmt.Errorf("%w: shadow-tls+%v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func (s *Dialer) ListenPacket(ctx context.Context, address string) (net.PacketConn, error) {
	if s.cfg.PassthroughUdp {
		return s.ParentDialer.ListenPacket(ctx, address)
	}
	return nil, fmt.Errorf("%w: shadow-tls+udp", netproxy.UnsupportedTunnelTypeError)
}
