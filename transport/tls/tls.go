package tls

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

// Tls is a base Tls struct
type Tls struct {
	protocol.StatelessDialer
	addr                string
	tlsImplentation     string
	passthroughUdp      bool
	fragmentation       bool
	fragmentMinLength   int64
	fragmentMaxLength   int64
	fragmentMinInterval int64
	fragmentMaxInterval int64

	tlsConfig  *utls.Config
	utlsConfig *utls.Config
	utlsID     *utls.ClientHelloID
}

type TLSConfig struct {
	Host           string
	Sni            string
	Alpn           string
	PassthroughUdp bool

	AllowInsecure bool
}

// NewTls returns a Tls infra.
func (s *TLSConfig) Dialer(option *dialer.ExtraOption, nextDialer netproxy.Dialer) (netproxy.Dialer, error) {
	if option == nil {
		option = &dialer.ExtraOption{}
	}
	t := &Tls{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: nextDialer,
		},
		addr:            s.Host,
		tlsImplentation: option.TlsImplementation,
		passthroughUdp:  s.PassthroughUdp,
	}
	// Derive the SNI locally: a TLSConfig is shared by every dial through the
	// same upstream, so writing s.Sni here raced concurrent dials and let one
	// dial's host decide another's SNI.
	sni := s.Sni
	if sni == "" {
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
		t.tlsConfig.NextProtos = strings.Split(s.Alpn, ",")
	}

	if option.TlsFragment {
		t.fragmentation = true
		minLen, maxLen, err := ParseFragmentRange(option.TlsFragmentLength)
		if err != nil {
			return nil, err
		}
		t.fragmentMinLength = minLen
		t.fragmentMaxLength = maxLen
		minInterval, maxInterval, err := ParseFragmentRange(option.TlsFragmentInterval)
		if err != nil {
			return nil, err
		}
		t.fragmentMinInterval = minInterval
		t.fragmentMaxInterval = maxInterval
	}
	if option.TlsImplementation == "utls" {
		utlsID, err := nameToUtlsClientHelloID(option.UtlsImitate)
		if err != nil {
			return nil, err
		}
		t.utlsID = utlsID
		t.utlsConfig = &utls.Config{
			ServerName:         sni,
			InsecureSkipVerify: s.AllowInsecure || option.AllowInsecure,
			NextProtos:         t.tlsConfig.NextProtos,
			// 内存优化：只保留成熟、低分配的传统曲线
			CurvePreferences: []utls.CurveID{
				utls.X25519,
				utls.CurveP256,
				utls.CurveP384,
			},
		}
	}
	return t, nil
}

func (s *Tls) DialContext(ctx context.Context, network, addr string) (c net.Conn, err error) {
	switch network {
	case "tcp":
		hsStart := time.Now()
		rc, err := s.ParentDialer.DialContext(ctx, network, s.addr)
		if err != nil {
			return nil, fmt.Errorf("[Tls]: dial to %s: %w", s.addr, err)
		}

		if s.fragmentation {
			rc = NewFragmentConn(rc, s.fragmentMinLength, s.fragmentMaxLength, s.fragmentMinInterval, s.fragmentMaxInterval)
		}

		// The TLS conn wraps the underlay directly, so each record leaves as
		// its own underlying write: that pacing is the camouflage contract of
		// every TLS-emitting transport. A record coalescer folds a write burst
		// into one giant socket write, a pattern no browser produces, and
		// production filters were observed (2026-10) blackholing exactly those
		// large-response flows while small ones passed.
		// (Revert of koutbound e3596a5, matching koutbound 131419a.)
		var tlsConn interface {
			net.Conn
			HandshakeContext(context.Context) error
		}

		switch s.tlsImplentation {
		case "tls":
			tlsConn = utls.Client(rc, s.tlsConfig)

		case "utls":
			uConn, err := NewUClient(rc, s.utlsConfig.Clone(), *s.utlsID)
			if err != nil {
				rc.Close()
				return nil, err
			}
			tlsConn = uConn

		default:
			rc.Close()
			return nil, fmt.Errorf("unknown tls implementation: %v", s.tlsImplentation)
		}

		if err := tlsConn.HandshakeContext(ctx); err != nil {
			tlsConn.Close()
			rc.Close()
			return nil, err
		}
		protocol.ReportHandshake(s.addr, time.Since(hsStart))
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
