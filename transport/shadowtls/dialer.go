package shadowtls

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"

	"github.com/daeuniverse/outbound/common/tlscert"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	utls "github.com/refraction-networking/utls"
)

// WrapDialer parses versionStr (empty defaults to 2) and wraps parent in a
// ShadowTLS v2/v3 dialer using cfg.
func WrapDialer(parent netproxy.Dialer, addr, versionStr string, cfg Config) (*Dialer, error) {
	version := 2
	if versionStr != "" {
		v, err := strconv.Atoi(versionStr)
		if err != nil {
			return nil, fmt.Errorf("parse shadow-tls version: %w", err)
		}
		version = v
	}
	cfg.Version = version
	return NewDialer(parent, addr, cfg)
}

// Dialer composes a ShadowTLS v2/v3 stream on top of the parent dialer.
// Any net.Conn-speaking outbound (shadowsocks, vless, vmess, trojan, anytls, ...)
// can run inside it, hence "middle-layer" combinator.
type Dialer struct {
	protocol.StatelessDialer
	addr          string
	cfg           Config
	clientHelloID utls.ClientHelloID
}

// NewDialer returns a ShadowTLS dialer wrapping parent.
func NewDialer(parent netproxy.Dialer, addr string, cfg Config) (*Dialer, error) {
	if parent == nil {
		return nil, errors.New("shadow-tls: nil parent dialer")
	}
	clientHelloID, err := validateConfig(cfg)
	if err != nil {
		return nil, err
	}
	if len(cfg.ALPN) > 0 {
		cfg.ALPN = append([]string(nil), cfg.ALPN...)
	}
	if !cfg.TLS.IsEmpty() {
		compiled, err := tlscert.Compile(cfg.TLS)
		if err != nil {
			return nil, err
		}
		cfg.compiledTLS = compiled
	}
	return &Dialer{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: parent,
		},
		addr:          addr,
		cfg:           cfg,
		clientHelloID: *clientHelloID,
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
		stream, err := newConnWithID(ctx, conn, s.cfg, s.clientHelloID)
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
