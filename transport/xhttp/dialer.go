package xhttp

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/common/quicwin"
	"github.com/daeuniverse/outbound/common/tlscert"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/protocol/tuic/congestion"
	transportTls "github.com/daeuniverse/outbound/transport/tls"
	"github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/http3"
	utls "github.com/refraction-networking/utls"
)

// EndpointConfig describes the underlying transport/security settings for an
// XHTTP uplink (primary) or split download endpoint.
type EndpointConfig struct {
	Address         string
	Host            string
	Path            string
	Security        string // "", "none", "tls", "reality"
	SNI             string
	ALPN            []string
	AllowInsecure   bool
	Fingerprint     string
	PublicKey       string
	ShortId         string
	SpiderX         string
	ECH             ech.Options
	KeepAlivePeriod time.Duration
	TLS             tlscert.Options
	UseEndpointTLS  bool
}

// DialerConfig groups the primary endpoint, optional split download endpoint,
// and XHTTP wire configuration.
type DialerConfig struct {
	Primary  EndpointConfig
	Download *EndpointConfig
	Config   *Config
}

// Dialer implements netproxy.Dialer on top of an XHTTP Client.
type Dialer struct {
	protocol.StatelessDialer
	lifecycleMu sync.Mutex
	mu          sync.Mutex
	closed      atomic.Bool
	client      *Client
	addr        string
	cfg         DialerConfig
	option      *dialer.ExtraOption
}

var closedChan = func() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

// completedEarlyConn adapts a 1-RTT quic.Connection (used when ECH disables
// 0-RTT DialEarly) to quic.EarlyConnection for http3.Transport.Dial.
type completedEarlyConn struct {
	quic.Connection
}

func (c completedEarlyConn) HandshakeComplete() <-chan struct{} {
	return closedChan
}

func (c completedEarlyConn) NextConnection(context.Context) (quic.Connection, error) {
	return c.Connection, nil
}

func normalizeSecurity(sec string) string {
	s := strings.ToLower(strings.TrimSpace(sec))
	if s == "" {
		return "none"
	}
	return s
}

func effectiveALPN(ep EndpointConfig) []string {
	if len(ep.ALPN) > 0 {
		out := make([]string, 0, len(ep.ALPN))
		for _, a := range ep.ALPN {
			if a = strings.TrimSpace(a); a != "" {
				out = append(out, a)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return []string{"h2"}
}

func deriveDefaultHeaders(fp string) http.Header {
	hdr := transportTls.FingerprintHeaders(fp)
	hdr.Del("Upgrade-Insecure-Requests")
	return hdr
}

func buildEndpointTransportMaker(parentDialer netproxy.Dialer, ep EndpointConfig, baseOpt *dialer.ExtraOption) (TransportMaker, bool, error) {
	sec := normalizeSecurity(ep.Security)
	alpn := effectiveALPN(ep)
	useH3 := isSingleALPN(alpn, "h3")
	useH1 := isSingleALPN(alpn, "http/1.1")
	effectiveTLS := baseOpt.TLS
	if ep.UseEndpointTLS {
		effectiveTLS = ep.TLS
	}

	if useH3 {
		if sec != "tls" {
			return nil, false, fmt.Errorf("xhttp: HTTP/3 requires security=tls, got %q", sec)
		}
		echState, err := ech.NewState(dialer.ResolveECH(ep.ECH, baseOpt))
		if err != nil {
			return nil, false, err
		}
		sni := ep.SNI
		if sni == "" {
			if host, _, serr := net.SplitHostPort(ep.Address); serr == nil {
				sni = host
			} else {
				sni = ep.Address
			}
		}
		win := quicwin.ForRxBytesPerSecWithRTT(0, baseOpt.BandwidthRTT)
		baseTLS := &utls.Config{
			ServerName:         sni,
			NextProtos:         []string{http3.NextProtoH3},
			InsecureSkipVerify: ep.AllowInsecure || baseOpt.AllowInsecure,
		}
		if err := tlscert.ApplyUTLS(baseTLS, effectiveTLS); err != nil {
			return nil, false, err
		}
		dialQUIC := func(ctx context.Context, qcfg *quic.Config) (quic.EarlyConnection, error) {
			udpAddr, err := direct.ResolveUDPAddrWithDialer(ctx, parentDialer, ep.Address)
			if err != nil {
				return nil, fmt.Errorf("xhttp h3 resolve %s: %w", ep.Address, err)
			}
			pconn, err := parentDialer.ListenPacket(ctx, udpAddr.String())
			if err != nil {
				return nil, fmt.Errorf("xhttp h3 listen %s: %w", ep.Address, err)
			}
			qt := &quic.Transport{Conn: pconn}
			closeUnderlay := sync.OnceFunc(func() {
				_ = qt.Close()
				_ = pconn.Close()
			})
			qc, err := ech.DialRetry(ctx, echState, sni, func(ctx context.Context, echList []byte) (quic.EarlyConnection, error) {
				cfg := qcfg.Clone()
				cfg.InitialStreamReceiveWindow = win.InitialStream
				cfg.MaxStreamReceiveWindow = win.MaxStream
				cfg.InitialConnectionReceiveWindow = win.InitialConn
				cfg.MaxConnectionReceiveWindow = win.MaxConn
				cfg.InitialCongestionControl = congestion.NewInitialSender("", udpAddr)
				if len(echList) > 0 {
					attemptTLS := baseTLS.Clone()
					attemptTLS.ClientSessionCache = nil
					ech.ApplyUTLS(attemptTLS, echList)
					c, derr := qt.Dial(ctx, udpAddr, attemptTLS, cfg)
					if derr != nil {
						return nil, derr
					}
					return completedEarlyConn{Connection: c}, nil
				}
				return qt.DialEarly(ctx, udpAddr, baseTLS, cfg)
			})
			if err != nil {
				closeUnderlay()
				return nil, err
			}
			context.AfterFunc(qc.Context(), closeUnderlay)
			return qc, nil
		}
		return func() http.RoundTripper {
			return NewTransport(TransportOptions{
				UseTLS:          true,
				ALPN:            alpn,
				KeepAlivePeriod: ep.KeepAlivePeriod,
				DialQUIC:        dialQUIC,
			})
		}, false, nil
	}

	switch sec {
	case "none":
		dialRaw := func(ctx context.Context) (net.Conn, error) {
			return parentDialer.DialContext(ctx, "tcp", ep.Address)
		}
		return func() http.RoundTripper {
			return NewTransport(TransportOptions{
				UseTLS:          false,
				ALPN:            alpn,
				KeepAlivePeriod: ep.KeepAlivePeriod,
				DialRaw:         dialRaw,
			})
		}, false, nil

	case "tls":
		optCopy := *baseOpt
		optCopy.TLS = effectiveTLS
		if ep.Fingerprint != "" {
			optCopy.TlsImplementation = "utls"
			optCopy.UtlsImitate = ep.Fingerprint
		} else if optCopy.TlsImplementation == "" {
			optCopy.TlsImplementation = "tls"
		}
		alpnStr := "h2"
		if useH1 {
			alpnStr = "http/1.1"
		}
		tlsCfg := &transportTls.TLSConfig{
			Host:          ep.Address,
			Sni:           ep.SNI,
			Alpn:          alpnStr,
			AllowInsecure: ep.AllowInsecure || baseOpt.AllowInsecure,
			ECH:           ep.ECH,
		}
		tlsDialer, err := tlsCfg.Dialer(&optCopy, parentDialer)
		if err != nil {
			return nil, false, err
		}
		dialTLS := func(ctx context.Context) (net.Conn, error) {
			return tlsDialer.DialContext(ctx, "tcp", ep.Address)
		}
		return func() http.RoundTripper {
			return NewTransport(TransportOptions{
				UseTLS:          true,
				ALPN:            alpn,
				KeepAlivePeriod: ep.KeepAlivePeriod,
				DialTLS:         dialTLS,
			})
		}, false, nil

	case "reality":
		if useH1 {
			return nil, false, fmt.Errorf("xhttp: security=reality does not support alpn=http/1.1")
		}
		fp := ep.Fingerprint
		if fp == "" {
			fp = baseOpt.UtlsImitate
		}
		if fp == "" {
			fp = "chrome"
		}
		u := url.URL{
			Scheme: "reality",
			Host:   ep.Address,
			RawQuery: url.Values{
				"sni":  []string{ep.SNI},
				"fp":   []string{fp},
				"sid":  []string{ep.ShortId},
				"pbk":  []string{ep.PublicKey},
				"spx":  []string{ep.SpiderX},
				"alpn": []string{strings.Join(alpn, ",")},
			}.Encode(),
		}
		optCopy := *baseOpt
		optCopy.TLS = effectiveTLS
		realityDialer, err := transportTls.NewRealityWithOption(u.String(), parentDialer, &optCopy)
		if err != nil {
			return nil, false, err
		}
		dialTLS := func(ctx context.Context) (net.Conn, error) {
			return realityDialer.DialContext(ctx, "tcp", ep.Address)
		}
		return func() http.RoundTripper {
			return NewTransport(TransportOptions{
				UseTLS:          true,
				ALPN:            alpn,
				KeepAlivePeriod: ep.KeepAlivePeriod,
				DialTLS:         dialTLS,
			})
		}, true, nil

	default:
		return nil, false, fmt.Errorf("xhttp: unsupported security mode %q", sec)
	}
}

func endpointHost(ep EndpointConfig) string {
	if ep.Host != "" {
		return ep.Host
	}
	if ep.SNI != "" {
		return formatHost(ep.SNI)
	}
	if host, _, serr := net.SplitHostPort(ep.Address); serr == nil {
		return formatHost(host)
	}
	return formatHost(ep.Address)
}

func buildXHTTPClient(parentDialer netproxy.Dialer, cfg DialerConfig, option *dialer.ExtraOption) (*Client, error) {
	var localCfg Config
	if cfg.Config != nil {
		localCfg = *cfg.Config
		localCfg.prepared = false
		if localCfg.DownloadConfig != nil {
			dl := *localCfg.DownloadConfig
			dl.prepared = false
			localCfg.DownloadConfig = &dl
		}
	}
	cfg.Config = &localCfg
	primaryMaker, hasReality, err := buildEndpointTransportMaker(parentDialer, cfg.Primary, option)
	if err != nil {
		return nil, err
	}
	if normalizeSecurity(cfg.Primary.Security) == "none" {
		cfg.Config.Scheme = "http"
	} else {
		cfg.Config.Scheme = "https"
	}
	if cfg.Config.Host == "" {
		cfg.Config.Host = endpointHost(cfg.Primary)
	}
	if cfg.Config.Path == "" {
		cfg.Config.Path = cfg.Primary.Path
	}
	if cfg.Config.DefaultHeaders == nil {
		fp := cfg.Primary.Fingerprint
		if fp == "" {
			fp = option.UtlsImitate
		}
		cfg.Config.DefaultHeaders = deriveDefaultHeaders(fp)
	}

	var downloadMaker TransportMaker
	if cfg.Download != nil {
		dlMaker, _, dlErr := buildEndpointTransportMaker(parentDialer, *cfg.Download, option)
		if dlErr != nil {
			return nil, fmt.Errorf("xhttp download endpoint: %w", dlErr)
		}
		downloadMaker = dlMaker
		if cfg.Config.DownloadConfig == nil {
			dlCfg := *cfg.Config
			dlCfg.DownloadConfig = nil
			dlCfg.ReuseConfig = nil
			dlCfg.Host = ""
			dlCfg.Path = ""
			dlCfg.DefaultHeaders = nil
			dlCfg.prepared = false
			cfg.Config.DownloadConfig = &dlCfg
		}
		if normalizeSecurity(cfg.Download.Security) == "none" {
			cfg.Config.DownloadConfig.Scheme = "http"
		} else {
			cfg.Config.DownloadConfig.Scheme = "https"
		}
		if cfg.Config.DownloadConfig.Host == "" {
			cfg.Config.DownloadConfig.Host = endpointHost(*cfg.Download)
		}
		if cfg.Config.DownloadConfig.Path == "" {
			cfg.Config.DownloadConfig.Path = cfg.Download.Path
		}
		if cfg.Config.DownloadConfig.DefaultHeaders == nil {
			fp := cfg.Download.Fingerprint
			if fp == "" {
				fp = option.UtlsImitate
			}
			cfg.Config.DownloadConfig.DefaultHeaders = deriveDefaultHeaders(fp)
		}
	}

	return NewClient(cfg.Config, primaryMaker, downloadMaker, hasReality)
}

// NewDialer constructs an XHTTP netproxy.Dialer layered on parentDialer.
func NewDialer(parentDialer netproxy.Dialer, cfg DialerConfig, option *dialer.ExtraOption) (*Dialer, error) {
	if parentDialer == nil {
		parentDialer = direct.Direct
	}
	if option == nil {
		option = &dialer.ExtraOption{}
	}
	client, err := buildXHTTPClient(parentDialer, cfg, option)
	if err != nil {
		return nil, err
	}
	return &Dialer{
		StatelessDialer: protocol.StatelessDialer{ParentDialer: parentDialer},
		client:          client,
		addr:            cfg.Primary.Address,
		cfg:             cfg,
		option:          option,
	}, nil
}

func (d *Dialer) Connect() error {
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()
	if d.ParentDialer != nil {
		if err := d.StatelessDialer.Connect(); err != nil {
			return err
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.client == nil {
		client, err := buildXHTTPClient(d.ParentDialer, d.cfg, d.option)
		if err != nil {
			return err
		}
		d.client = client
	}
	d.closed.Store(false)
	return nil
}

func (d *Dialer) Alive() bool {
	return !d.closed.Load() && d.ParentDialer != nil && d.ParentDialer.Alive()
}

func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp":
		d.mu.Lock()
		client := d.client
		closed := d.closed.Load()
		d.mu.Unlock()
		if closed || client == nil {
			return nil, net.ErrClosed
		}
		hsStart := time.Now()
		conn, err := client.Dial(ctx)
		if err != nil {
			return nil, fmt.Errorf("[XHTTP]: dial to %s: %w", d.addr, err)
		}
		protocol.ReportHandshake(d.addr, time.Since(hsStart))
		return conn, nil
	case "udp":
		return nil, fmt.Errorf("%w: xhttp+udp", netproxy.UnsupportedTunnelTypeError)
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func (d *Dialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	return nil, fmt.Errorf("%w: xhttp+udp", netproxy.UnsupportedTunnelTypeError)
}

func (d *Dialer) Disconnect() error {
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()
	d.closed.Store(true)
	d.mu.Lock()
	client := d.client
	d.client = nil
	d.mu.Unlock()
	if client != nil {
		_ = client.Close()
	}
	if d.ParentDialer != nil {
		return d.StatelessDialer.Disconnect()
	}
	return nil
}
