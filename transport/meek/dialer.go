package meek

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/common/tlscert"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

type Dialer struct {
	protocol.StatelessDialer
	tripper *httpTripperClient
}

// Config carries structured parameters for NewFromConfig without URL encoding.
type Config struct {
	Host          string
	URL           string
	ALPN          []string
	ServerName    string
	AllowInsecure bool
	ECH           ech.Options
	TLS           tlscert.Options
}

// NewFromConfig constructs a meek Dialer directly from structured config.
func NewFromConfig(cfg Config, d netproxy.Dialer) (*Dialer, error) {
	if cfg.URL == "" {
		return nil, fmt.Errorf("NewMeek: url is empty")
	}
	meekUrl, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("NewMeek: %w", err)
	}
	if meekUrl.Scheme != "https" {
		return nil, fmt.Errorf("NewMeek: unimplemented backdrop")
	}
	alpn := cfg.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h2", "http/1.1"}
	}
	serverName := cfg.ServerName
	if serverName == "" {
		uHost, mHost := cfg.Host, meekUrl.Hostname()
		_, uIsIP := netip.ParseAddr(uHost)
		_, mIsIP := netip.ParseAddr(mHost)
		if uHost != "" && (uIsIP != nil || mHost == "" || mIsIP == nil) {
			serverName = uHost
		} else {
			serverName = mHost
		}
	}
	echState, err := ech.NewState(cfg.ECH)
	if err != nil {
		return nil, fmt.Errorf("NewMeek: %w", err)
	}

	tlsCfg := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: cfg.AllowInsecure,
		NextProtos:         alpn,
	}
	if err := tlscert.ApplyStdTLS(tlsCfg, cfg.TLS); err != nil {
		return nil, fmt.Errorf("NewMeek: %w", err)
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			rc, err := d.DialContext(ctx, network, addr)
			if err != nil {
				return nil, fmt.Errorf("[Meek]: dial to %s: %w", addr, err)
			}
			return rc, nil
		},
		TLSClientConfig:   tlsCfg,
		ForceAttemptHTTP2: true,
		// Without an idle timeout the transport pins its TLS
		// connections (and their read/write goroutines) for the
		// process lifetime; nothing reaps transports explicitly.
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if echState != nil {
		tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return ech.DialRetry(ctx, echState, serverName, func(ctx context.Context, echList []byte) (net.Conn, error) {
				rc, err := d.DialContext(ctx, network, addr)
				if err != nil {
					return nil, fmt.Errorf("[Meek]: dial to %s: %w", addr, err)
				}
				cfg := tlsCfg.Clone()
				if cfg.ServerName == "" {
					if host, _, serr := net.SplitHostPort(addr); serr == nil {
						cfg.ServerName = host
					}
				}
				ech.ApplyStdTLS(cfg, echList)
				tc := tls.Client(rc, cfg)
				hsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				err = tc.HandshakeContext(hsCtx)
				cancel()
				if err != nil {
					_ = tc.Close()
					return nil, err
				}
				return tc, nil
			})
		}
	}

	// The HTTP transport is built once per dialer: the meek URL, the TLS
	// settings and the parent dialer never vary per connection, so no
	// cross-proxy cache is needed.
	return &Dialer{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: d,
		},
		tripper: &httpTripperClient{
			url:          cfg.URL,
			parsedURL:    meekUrl,
			roundTripper: tr,
		},
	}, nil
}

func NewDialer(s string, d netproxy.Dialer) (*Dialer, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("NewMeek: %w", err)
	}

	query := u.Query()
	echOpts, err := dialer.ParseECH(query)
	if err != nil {
		return nil, fmt.Errorf("NewMeek: %w", err)
	}
	return NewFromConfig(Config{
		Host:          u.Hostname(),
		URL:           query.Get("url"),
		ALPN:          dialer.ParseALPN(query),
		ServerName:    query.Get("serverName"),
		AllowInsecure: dialer.ParseAllowInsecure(query),
		ECH:           echOpts,
	}, d)
}

var defaultClientConfig = &config{
	MaxWriteSize:             65536,
	WaitSubsequentWriteMs:    10,
	InitialPollingIntervalMs: 100,
	MaxPollingIntervalMs:     1000,
	MinPollingIntervalMs:     10,
	BackoffFactor:            1.5,
	FailedRetryIntervalMs:    1000,
}

func (m *Dialer) DialContext(ctx context.Context, network, addr string) (c net.Conn, err error) {
	switch network {
	case "tcp":
		assembler := newAssemblerClient(m.tripper, defaultClientConfig)
		session, err := assembler.NewSession(ctx)
		if err != nil {
			return nil, err
		}
		if s, ok := session.(*assemblerClientSession); ok && addr != "" {
			s.remoteAddr = netproxy.NewAddr("tcp", addr)
		}

		return session, nil
	case "udp":
		return nil, fmt.Errorf("%w: meek+udp", netproxy.UnsupportedTunnelTypeError)
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func (m *Dialer) ListenPacket(ctx context.Context, address string) (net.PacketConn, error) {
	return nil, fmt.Errorf("%w: meek does not support UDP", netproxy.UnsupportedTunnelTypeError)
}

func (m *Dialer) Disconnect() error {
	if m.tripper != nil {
		if tr, ok := m.tripper.roundTripper.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
	if m.ParentDialer != nil {
		return m.ParentDialer.Disconnect()
	}
	return nil
}
