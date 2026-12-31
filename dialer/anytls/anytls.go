package anytls

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	anytlsprotocol "github.com/daeuniverse/outbound/protocol/anytls"
	"github.com/daeuniverse/outbound/transport/shadowtls"
	tlsx "github.com/daeuniverse/outbound/transport/tls"
)

func init() {
	dialer.FromLinkRegister("anytls", NewAnytls)
}

type Anytls struct {
	link     string
	Name     string
	Auth     string
	Host     string
	Sni      string
	Insecure bool

	IdleSessionCheckInterval time.Duration
	IdleSessionTimeout       time.Duration
	// MinIdleSession is nil unless `minIdleSession` was present in the
	// link. nil = default watermark (10); 0 or negative = idle pool
	// disabled.
	MinIdleSession *int
	// SessionAsConn enables the session-as-conn fast path. Default true:
	// only an explicit `mode=stream` query parameter opts back into the
	// classic stream path.
	SessionAsConn bool
	Fingerprint   string
	Security      string
	Stls          string
	StlsPass      string
	StlsSni       string
	StlsStrict    bool
	ECH           ech.Options
}

func NewAnytls(link string) (dialer.Dialer, *dialer.Property, error) {
	scheme, _, ok := strings.Cut(link, "://")
	if !ok || strings.ToLower(scheme) != "anytls" {
		return nil, nil, dialer.InvalidParameterErr
	}
	s, err := parseAnytlsURL(link)
	if err != nil {
		return nil, nil, err
	}
	return s, &dialer.Property{
		Name:     s.Name,
		Protocol: "anytls",
		Address:  s.Host,
		Link:     s.link,
	}, nil
}

func parseAnytlsURL(link string) (*Anytls, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	sni := q.Get("peer")
	if len(sni) == 0 {
		sni = q.Get("sni")
	}
	explicitSNI := len(sni) > 0
	if !explicitSNI {
		// disable the SNI
		sni = "127.0.0.1"
	}
	name := u.Fragment
	if len(name) == 0 {
		name = "anytls"
	}

	// Parse idle session configuration (optional).
	var idleCheckInterval, idleTimeout time.Duration
	var minIdleSession *int
	if s := q.Get("idleCheckInterval"); s != "" {
		idleCheckInterval, _ = time.ParseDuration(s)
	}
	if s := q.Get("idleTimeout"); s != "" {
		idleTimeout, _ = time.ParseDuration(s)
	}
	// Presence of the key is what matters: `minIdleSession=0` (or a
	// negative value) explicitly disables the idle pool, while omitting
	// the key keeps the default watermark. A malformed value is ignored
	// (falls back to the default) rather than silently disabling the pool.
	if s := q.Get("minIdleSession"); s != "" {
		if v, err := strconv.Atoi(s); err == nil {
			minIdleSession = &v
		}
	}

	// The session-as-conn fast path is the default; an explicit
	// `mode=stream` opts back into the classic stream path.
	sessionAsConn := q.Get("mode") != "stream"
	echOpts, err := dialer.ParseECH(q)
	if err != nil {
		return nil, err
	}
	// When no explicit SNI was set, sni defaults to "127.0.0.1" which cannot be
	// queried for DNS HTTPS records. Fall back to the proxy hostname so ?ech=1
	// works out of the box on domain-addressed anytls links.
	if !explicitSNI && echOpts.IsEnabled() && echOpts.Config == "" && echOpts.QueryServerName == "" {
		if host := u.Hostname(); host != "" {
			if _, ipErr := netip.ParseAddr(host); ipErr != nil {
				echOpts.QueryServerName = host
			}
		}
	}

	antls := &Anytls{
		link:                     link,
		Name:                     name,
		Auth:                     u.User.Username(),
		Host:                     u.Host,
		Sni:                      sni,
		Insecure:                 dialer.ParseAllowInsecure(q),
		IdleSessionCheckInterval: idleCheckInterval,
		IdleSessionTimeout:       idleTimeout,
		MinIdleSession:           minIdleSession,
		SessionAsConn:            sessionAsConn,
		Fingerprint:              q.Get("fp"),
		Security:                 q.Get("security"),
		Stls:                     q.Get("stls"),
		StlsPass:                 q.Get("stlspass"),
		StlsSni:                  q.Get("stlsni"),
		StlsStrict:               dialer.ParseBoolQuery(q, "stlsstrict", "stls_strict"),
		ECH:                      echOpts,
	}

	return antls, nil
}

func (s *Anytls) Dialer(option *dialer.ExtraOption, parentDialer netproxy.Dialer) (netproxy.Dialer, error) {
	var tlsOpt dialer.ExtraOption
	if option != nil {
		tlsOpt = *option
	}
	if s.Fingerprint != "" {
		tlsOpt.TlsImplementation = "utls"
		tlsOpt.UtlsImitate = s.Fingerprint
	}
	if s.Stls != "" {
		version, err := strconv.Atoi(s.Stls)
		if err != nil {
			return nil, fmt.Errorf("parse shadow-tls version: %w", err)
		}
		stlsSni := s.StlsSni
		if stlsSni == "" {
			if s.Sni != "" && s.Sni != "127.0.0.1" {
				stlsSni = s.Sni
			} else if host, _, serr := net.SplitHostPort(s.Host); serr == nil {
				stlsSni = host
			}
		}
		fp := s.Fingerprint
		if fp == "" {
			fp = tlsOpt.UtlsImitate
		}
		frag, err := tlsx.ParseFragmentConfig(true, &tlsOpt)
		if err != nil {
			return nil, err
		}
		if parentDialer, err = shadowtls.NewDialer(parentDialer, s.Host, shadowtls.Config{
			Password:      s.StlsPass,
			Version:       version,
			Sni:           stlsSni,
			Fingerprint:   fp,
			AllowInsecure: s.Insecure || tlsOpt.AllowInsecure,
			StrictMode:    s.StlsStrict,
			Fragment:      frag,
		}); err != nil {
			return nil, err
		}
		tlsOpt.TlsFragment = false
	}
	return protocol.NewDialer(
		"anytls",
		parentDialer,
		protocol.Header{
			ProxyAddress: s.Host,
			Password:     s.Auth,
			Feature1: &anytlsprotocol.Feature1{
				IdleSessionCheckInterval: s.IdleSessionCheckInterval,
				IdleSessionTimeout:       s.IdleSessionTimeout,
				MinIdleSession:           s.MinIdleSession,
				SessionAsConn:            s.SessionAsConn,
				TlsOption:                &tlsOpt,
				SkipTLS:                  strings.EqualFold(s.Security, "none"),
			},
			TlsConfig: &utls.Config{
				ServerName:         s.Sni,
				InsecureSkipVerify: s.Insecure || tlsOpt.AllowInsecure,
			},
			ECH: dialer.ResolveECH(s.ECH, &tlsOpt),
		})
}
