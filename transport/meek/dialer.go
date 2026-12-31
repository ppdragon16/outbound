package meek

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

type Dialer struct {
	protocol.StatelessDialer
	tripper *httpTripperClient
}

func NewDialer(s string, d netproxy.Dialer) (*Dialer, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("NewMeek: %w", err)
	}

	query := u.Query()
	rawURL := query.Get("url")
	if rawURL == "" {
		return nil, fmt.Errorf("NewMeek: url is empty")
	}

	meekUrl, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("NewMeek: %w", err)
	}
	if meekUrl.Scheme != "https" {
		return nil, fmt.Errorf("NewMeek: unimplemented backdrop")
	}

	alpn := []string{"h2", "http/1.1"}
	if qAlpn := query.Get("alpn"); qAlpn != "" {
		var filtered []string
		for _, tok := range strings.Split(qAlpn, ",") {
			if tok = strings.TrimSpace(tok); tok != "" {
				filtered = append(filtered, tok)
			}
		}
		if len(filtered) > 0 {
			alpn = filtered
		}
	}
	serverName := query.Get("serverName")
	if serverName == "" {
		uHost := u.Hostname()
		mHost := meekUrl.Hostname()
		if uHost != "" {
			if _, err := netip.ParseAddr(uHost); err == nil && mHost != "" {
				if _, merr := netip.ParseAddr(mHost); merr != nil {
					serverName = mHost
				} else {
					serverName = uHost
				}
			} else {
				serverName = uHost
			}
		} else {
			serverName = mHost
		}
	}

	echOpts, err := dialer.ParseECH(query)
	if err != nil {
		return nil, fmt.Errorf("NewMeek: %w", err)
	}
	echState, err := ech.NewState(echOpts)
	if err != nil {
		return nil, fmt.Errorf("NewMeek: %w", err)
	}

	tlsCfg := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: dialer.ParseAllowInsecure(query),
		NextProtos:         alpn,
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
			url:          rawURL,
			roundTripper: tr,
		},
	}, nil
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
