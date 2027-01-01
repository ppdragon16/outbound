package shadowtls

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	tlsx "github.com/daeuniverse/outbound/transport/tls"
)

func init() {
	dialer.FromLinkRegister("shadowtls", NewFromLink)
	dialer.FromLinkRegister("shadow-tls", NewFromLink)
}

// LinkConfig represents a standalone ShadowTLS hop parsed from a
// shadowtls:// or shadow-tls:// URI.
type LinkConfig struct {
	Name           string
	Host           string
	Password       string
	Version        int
	Sni            string
	Fingerprint    string
	ALPN           []string
	AllowInsecure  bool
	StrictMode     bool
	PassthroughUdp bool
}

// NewFromLink parses a shadowtls:// or shadow-tls:// link for dialer.NewFromLink.
func NewFromLink(link string) (dialer.Dialer, *dialer.Property, error) {
	cfg, err := ParseURL(link)
	if err != nil {
		return nil, nil, err
	}
	return cfg, &dialer.Property{
		Name:     cfg.Name,
		Address:  cfg.Host,
		Protocol: "shadowtls",
		Link:     cfg.ExportToURL(),
	}, nil
}

// ParseURL parses a shadowtls:// or shadow-tls:// link into a LinkConfig.
//
// Supported format:
//
//	shadowtls://[password@]host:port?version=3&sni=example.com&fp=chrome&alpn=h2,http/1.1&allowInsecure=1&strict=1&passthroughUdp=1#name
func ParseURL(link string) (*LinkConfig, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("%w: parse shadowtls link: %v", dialer.InvalidParameterErr, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "shadowtls" && scheme != "shadow-tls" {
		return nil, fmt.Errorf("%w: unexpected shadowtls scheme %q", dialer.InvalidParameterErr, u.Scheme)
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" {
		return nil, fmt.Errorf("%w: invalid shadowtls host:port %q", dialer.InvalidParameterErr, u.Host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("%w: invalid shadowtls port %q", dialer.InvalidParameterErr, portStr)
	}
	q := u.Query()
	var password string
	if u.User != nil {
		password = u.User.Username()
		if p, ok := u.User.Password(); ok {
			password += ":" + p
		}
	}
	if password == "" {
		password = dialer.FirstNonEmptyQuery(q, "password", "pass")
	}
	if password == "" {
		return nil, fmt.Errorf("%w: shadow-tls password is required", dialer.InvalidParameterErr)
	}
	version := 3
	if vStr := dialer.FirstNonEmptyQuery(q, "version", "v"); vStr != "" {
		v, err := strconv.Atoi(vStr)
		if err != nil || (v != 2 && v != 3) {
			return nil, fmt.Errorf("%w: unsupported shadow-tls version %q (supported: 2, 3)", dialer.InvalidParameterErr, vStr)
		}
		version = v
	}
	sni := dialer.FirstNonEmptyQuery(q, "sni", "host", "peer")
	if sni == "" {
		sni = host
	}
	fp := dialer.FirstNonEmptyQuery(q, "fp", "fingerprint", "client-fingerprint")
	if fp != "" {
		if _, err := tlsx.NameToUtlsClientHelloID(fp); err != nil {
			return nil, fmt.Errorf("%w: %v", dialer.InvalidParameterErr, err)
		}
	}
	return &LinkConfig{
		Name:           u.Fragment,
		Host:           net.JoinHostPort(host, strconv.Itoa(port)),
		Password:       password,
		Version:        version,
		Sni:            sni,
		Fingerprint:    fp,
		ALPN:           dialer.ParseALPN(q),
		AllowInsecure:  dialer.ParseAllowInsecure(q) || dialer.ParseBoolQuery(q, "skip-cert-verify"),
		StrictMode:     dialer.ParseBoolQuery(q, "strict", "strict_mode", "strict-mode"),
		PassthroughUdp: dialer.ParseBoolQuery(q, "passthroughUdp", "passthrough_udp", "passthrough-udp"),
	}, nil
}

// ExportToURL serializes LinkConfig into a canonical shadowtls:// link.
func (l *LinkConfig) ExportToURL() string {
	q := url.Values{}
	version := l.Version
	if version == 0 {
		version = 3
	}
	q.Set("version", strconv.Itoa(version))
	common.SetValue(&q, "sni", l.Sni)
	common.SetValue(&q, "fp", l.Fingerprint)
	if len(l.ALPN) > 0 {
		q.Set("alpn", strings.Join(l.ALPN, ","))
	}
	if l.AllowInsecure {
		q.Set("allowInsecure", "1")
	}
	if l.StrictMode {
		q.Set("strict", "1")
	}
	if l.PassthroughUdp {
		q.Set("passthroughUdp", "1")
	}
	u := url.URL{
		Scheme:   "shadowtls",
		User:     url.User(l.Password),
		Host:     l.Host,
		RawQuery: q.Encode(),
		Fragment: l.Name,
	}
	return u.String()
}

// Dialer wraps parentDialer with a ShadowTLS dialer configured from l and option.
func (l *LinkConfig) Dialer(option *dialer.ExtraOption, parentDialer netproxy.Dialer) (netproxy.Dialer, error) {
	if option == nil {
		option = &dialer.ExtraOption{}
	}
	fp := l.Fingerprint
	if fp == "" {
		fp = option.UtlsImitate
	}
	frag, err := tlsx.ParseFragmentConfig(true, option)
	if err != nil {
		return nil, err
	}
	version := l.Version
	if version == 0 {
		version = 3
	}
	sni := l.Sni
	if sni == "" {
		if h, _, serr := net.SplitHostPort(l.Host); serr == nil {
			sni = h
		} else {
			sni = l.Host
		}
	}
	return NewDialer(parentDialer, l.Host, Config{
		Password:       l.Password,
		Version:        version,
		Sni:            sni,
		Fingerprint:    fp,
		ALPN:           l.ALPN,
		AllowInsecure:  l.AllowInsecure || option.AllowInsecure,
		StrictMode:     l.StrictMode,
		PassthroughUdp: l.PassthroughUdp,
		Fragment:       frag,
		TLS:            option.TLS,
	})
}
