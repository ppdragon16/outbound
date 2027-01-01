package tls

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/common/tlscert"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

// Tls is a base Tls struct
type Tls struct {
	protocol.StatelessDialer
	addr            string
	tlsImplentation string
	passthroughUdp  bool
	fragment        FragmentConfig

	tlsConfig *utls.Config
	utlsID    *utls.ClientHelloID
	ech       *ech.State
}

type TLSConfig struct {
	Host           string
	Sni            string
	Alpn           string
	PassthroughUdp bool
	AllowInsecure  bool
	ECH            ech.Options
}

// NewTls returns a Tls infra.
func (s *TLSConfig) Dialer(option *dialer.ExtraOption, nextDialer netproxy.Dialer) (netproxy.Dialer, error) {
	if option == nil {
		option = &dialer.ExtraOption{}
	}
	impl := option.TlsImplementation
	if impl == "" {
		impl = "tls"
	}
	t := &Tls{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: nextDialer,
		},
		addr:            s.Host,
		tlsImplentation: impl,
		passthroughUdp:  s.PassthroughUdp,
	}
	// Derive the SNI locally: a TLSConfig is shared by every dial through the
	// same upstream, so writing s.Sni here raced concurrent dials and let one
	// dial's host decide another's SNI.
	sni := s.Sni
	if sni == "" && s.Host != "" {
		host, _, err := net.SplitHostPort(s.Host)
		if err != nil {
			return nil, err
		}
		sni = host
	}
	t.tlsConfig = &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: s.AllowInsecure || option.AllowInsecure,
	}
	if len(s.Alpn) > 0 {
		var protos []string
		for _, tok := range strings.Split(s.Alpn, ",") {
			if tok = strings.TrimSpace(tok); tok != "" {
				protos = append(protos, tok)
			}
		}
		if len(protos) > 0 {
			t.tlsConfig.NextProtos = protos
		}
	}

	var err error
	if t.fragment, err = ParseFragmentConfig(true, option); err != nil {
		return nil, err
	}
	if t.ech, err = ech.NewState(dialer.ResolveECH(s.ECH, option)); err != nil {
		return nil, err
	}
	if err = tlscert.ApplyUTLS(t.tlsConfig, option.TLS); err != nil {
		return nil, err
	}
	if impl == "utls" {
		utlsID, err := nameToUtlsClientHelloID(option.UtlsImitate)
		if err != nil {
			return nil, err
		}
		t.utlsID = utlsID
		// 内存优化：只保留成熟、低分配的传统曲线
		t.tlsConfig.CurvePreferences = []utls.CurveID{
			utls.X25519,
			utls.CurveP256,
			utls.CurveP384,
		}
	}
	return t, nil
}

func (s *Tls) DialContext(ctx context.Context, network, addr string) (c net.Conn, err error) {
	switch network {
	case "tcp":
		target := s.addr
		if target == "" {
			target = addr
		}
		serverName := s.tlsConfig.ServerName
		if serverName == "" {
			if host, _, serr := net.SplitHostPort(target); serr == nil {
				serverName = host
			} else {
				serverName = target
			}
		}
		hsStart := time.Now()
		tlsConn, err := ech.DialRetry(ctx, s.ech, serverName, func(ctx context.Context, echList []byte) (net.Conn, error) {
			rc, err := s.ParentDialer.DialContext(ctx, network, target)
			if err != nil {
				return nil, fmt.Errorf("[Tls]: dial to %s: %w", target, err)
			}
			rc = s.fragment.Wrap(rc)

			// The TLS conn wraps the underlay directly, so each record leaves as
			// its own underlying write: that pacing is the camouflage contract of
			// every TLS-emitting transport. A record coalescer folds a write burst
			// into one giant socket write, a pattern no browser produces, and
			// production filters were observed (2026-10) blackholing exactly those
			// large-response flows while small ones passed.
			// (Revert of koutbound e3596a5, matching koutbound 131419a.)
			var hc interface {
				net.Conn
				HandshakeContext(context.Context) error
			}

			cfg := s.tlsConfig
			if len(echList) > 0 || serverName != s.tlsConfig.ServerName {
				cfg = cfg.Clone()
				cfg.ServerName = serverName
				if len(echList) > 0 {
					ech.ApplyUTLS(cfg, echList)
				}
			}

			switch s.tlsImplentation {
			case "tls":
				hc = utls.Client(rc, cfg)

			case "utls":
				uConn, err := NewUClient(rc, cfg, *s.utlsID)
				if err != nil {
					rc.Close()
					return nil, err
				}
				hc = uConn

			default:
				rc.Close()
				return nil, fmt.Errorf("unknown tls implementation: %v", s.tlsImplentation)
			}

			if err := hc.HandshakeContext(ctx); err != nil {
				hc.Close()
				rc.Close()
				return nil, err
			}
			return hc, nil
		})
		if err != nil {
			return nil, err
		}
		protocol.ReportHandshake(target, time.Since(hsStart))
		return tlsConn, nil
	case "udp":
		if s.passthroughUdp {
			return s.ParentDialer.DialContext(ctx, network, addr)
		}
		return nil, fmt.Errorf("%w: tls+udp", netproxy.UnsupportedTunnelTypeError)
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func (s *Tls) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	if s.passthroughUdp {
		return s.ParentDialer.ListenPacket(ctx, addr)
	}
	return nil, fmt.Errorf("%w: tls+udp", netproxy.UnsupportedTunnelTypeError)
}
