package snell

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	snellproto "github.com/daeuniverse/outbound/protocol/snell"
	"github.com/daeuniverse/outbound/transport/shadowtls"
	"github.com/daeuniverse/outbound/transport/simpleobfs"
	tlsx "github.com/daeuniverse/outbound/transport/tls"
)

func init() {
	dialer.FromLinkRegister("snell", NewSnell)
}

// Snell holds parsed URI options for a Snell v4 (v5 TCP compatible) or v6 outbound.
type Snell struct {
	Name          string
	Server        string
	Port          int
	PSK           string
	UserKey       string
	Version       int
	Mode          string // v6 only: ""/"default", "unshaped", "unsafe-raw"
	Reuse         bool
	MaxIdle       int
	ObfsMode      string // v4 only: "", "none", "http", "tls"
	ObfsHost      string
	ObfsURI       string
	Stls          string
	StlsPass      string
	StlsSni       string
	StlsStrict    bool
	Fingerprint   string
	ALPN          []string
	AllowInsecure bool
}

func NewSnell(link string) (dialer.Dialer, *dialer.Property, error) {
	s, err := ParseSnellURL(link)
	if err != nil {
		return nil, nil, err
	}
	return s, &dialer.Property{
		Name:     s.Name,
		Address:  net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		Protocol: "snell",
		Link:     s.ExportToURL(),
	}, nil
}

// ParseSnellURL parses a snell:// link into a Snell dialer definition.
func ParseSnellURL(link string) (*Snell, error) {
	scheme, _, ok := strings.Cut(link, "://")
	if !ok || !strings.EqualFold(scheme, "snell") {
		return nil, dialer.InvalidParameterErr
	}
	u, err := url.Parse(link)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%w: missing snell server host", dialer.InvalidParameterErr)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("%w: invalid snell port %q", dialer.InvalidParameterErr, u.Port())
	}
	q := u.Query()

	if _, hasPass := u.User.Password(); hasPass {
		return nil, fmt.Errorf("%w: snell PSK in userinfo must percent-encode ':'", dialer.InvalidParameterErr)
	}
	psk := u.User.Username()
	if psk == "" {
		psk = q.Get("psk")
	}
	if psk == "" {
		return nil, fmt.Errorf("%w: missing snell PSK", dialer.InvalidParameterErr)
	}

	version := snellproto.Version4
	if rawVer := dialer.FirstNonEmptyQuery(q, "version", "v"); rawVer != "" {
		v, err := strconv.Atoi(rawVer)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid snell version %q", dialer.InvalidParameterErr, rawVer)
		}
		if v == snellproto.Version5 {
			// Snell v5 TCP wire format is identical to v4 (QUIC mode intentionally unsupported).
			v = snellproto.Version4
		}
		if v != snellproto.Version4 && v != snellproto.Version6 {
			return nil, fmt.Errorf("%w: unsupported snell version %d (want 4, 5, or 6)", dialer.InvalidParameterErr, v)
		}
		version = v
	}

	userKey := dialer.FirstNonEmptyQuery(q, "userkey", "user_key", "user-key", "client_id", "client-id")
	if len(userKey) > snellproto.MaxClientIDLen {
		return nil, fmt.Errorf("%w: snell userkey exceeds %d bytes", dialer.InvalidParameterErr, snellproto.MaxClientIDLen)
	}

	mode := strings.ToLower(strings.TrimSpace(q.Get("mode")))
	if mode != "" {
		if version != snellproto.Version6 {
			return nil, fmt.Errorf("%w: snell mode is only supported on version 6", dialer.InvalidParameterErr)
		}
		if _, err := snellproto.ParseV6Mode(mode); err != nil {
			return nil, fmt.Errorf("%w: %v", dialer.InvalidParameterErr, err)
		}
	}
	if version == snellproto.Version6 {
		if err := snellproto.ValidateV6PSK([]byte(psk)); err != nil {
			return nil, fmt.Errorf("%w: %v", dialer.InvalidParameterErr, err)
		}
	}

	obfsMode := strings.ToLower(strings.TrimSpace(dialer.FirstNonEmptyQuery(q, "obfs", "obfs_mode", "obfs-mode")))
	switch obfsMode {
	case "", "none":
		obfsMode = ""
	case "http", "tls":
		if version == snellproto.Version6 {
			return nil, fmt.Errorf("%w: snell v6 does not support obfs mode %q", dialer.InvalidParameterErr, obfsMode)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported snell obfs mode %q", dialer.InvalidParameterErr, obfsMode)
	}

	obfsHost := dialer.FirstNonEmptyQuery(q, "obfs_host", "obfs-host", "host")
	obfsURI := dialer.FirstNonEmptyQuery(q, "obfs_uri", "obfs-uri", "path")
	if obfsMode == "http" {
		if obfsHost == "" {
			obfsHost = "bing.com"
		}
		if obfsURI == "" {
			obfsURI = "/"
		}
	} else if obfsMode == "tls" && obfsHost == "" {
		obfsHost = "cloudfront.net"
	}

	stls := dialer.ParseShadowTLS(q)
	if stls.Version != "" && obfsMode != "" {
		return nil, fmt.Errorf("%w: shadow-tls and obfs mode %q are mutually exclusive", dialer.InvalidParameterErr, obfsMode)
	}

	var maxIdle int
	if rawMaxIdle := strings.TrimSpace(dialer.FirstNonEmptyQuery(q, "max_idle", "max-idle")); rawMaxIdle != "" {
		n, err := strconv.Atoi(rawMaxIdle)
		if err != nil || n < 0 || n > snellproto.MaxReusePoolIdle || strings.HasPrefix(rawMaxIdle, "+") {
			return nil, fmt.Errorf("%w: invalid snell max_idle %q", dialer.InvalidParameterErr, rawMaxIdle)
		}
		maxIdle = n
	}

	name := u.Fragment
	if name == "" {
		name = "snell"
	}
	return &Snell{
		Name:          name,
		Server:        host,
		Port:          port,
		PSK:           psk,
		UserKey:       userKey,
		Version:       version,
		Mode:          mode,
		Reuse:         dialer.ParseBoolQuery(q, "reuse"),
		MaxIdle:       maxIdle,
		ObfsMode:      obfsMode,
		ObfsHost:      obfsHost,
		ObfsURI:       obfsURI,
		Stls:          stls.Version,
		StlsPass:      stls.Pass,
		StlsSni:       stls.SNI,
		StlsStrict:    stls.Strict,
		Fingerprint:   q.Get("fp"),
		ALPN:          dialer.ParseALPN(q),
		AllowInsecure: dialer.ParseAllowInsecure(q),
	}, nil
}

// ExportToURL serializes s back into a canonical snell:// URI.
func (s *Snell) ExportToURL() string {
	ver := s.Version
	if ver == 0 || ver == snellproto.Version5 {
		ver = snellproto.Version4
	}
	q := url.Values{}
	q.Set("version", strconv.Itoa(ver))
	if ver == snellproto.Version6 && s.Mode != "" && s.Mode != "default" {
		q.Set("mode", s.Mode)
	}
	if s.UserKey != "" {
		q.Set("userkey", s.UserKey)
	}
	if s.Reuse {
		q.Set("reuse", "1")
	}
	if s.MaxIdle > 0 {
		q.Set("max_idle", strconv.Itoa(s.MaxIdle))
	}
	if s.ObfsMode != "" {
		q.Set("obfs", s.ObfsMode)
		if s.ObfsHost != "" {
			q.Set("obfs_host", s.ObfsHost)
		}
		if s.ObfsURI != "" && s.ObfsURI != "/" {
			q.Set("obfs_uri", s.ObfsURI)
		}
	}
	dialer.ExportShadowTLS(&q, dialer.ShadowTLSOptions{
		Version: s.Stls,
		Pass:    s.StlsPass,
		SNI:     s.StlsSni,
		Strict:  s.StlsStrict,
	}, "")
	if s.Fingerprint != "" {
		q.Set("fp", s.Fingerprint)
	}
	if len(s.ALPN) > 0 {
		q.Set("alpn", strings.Join(s.ALPN, ","))
	}
	if s.AllowInsecure {
		q.Set("allowInsecure", "1")
	}
	u := &url.URL{
		Scheme:   "snell",
		User:     url.User(s.PSK),
		Host:     net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		RawQuery: q.Encode(),
		Fragment: s.Name,
	}
	return u.String()
}

func (s *Snell) Dialer(option *dialer.ExtraOption, parentDialer netproxy.Dialer) (netproxy.Dialer, error) {
	if option == nil {
		option = &dialer.ExtraOption{}
	}
	proxyAddr := net.JoinHostPort(s.Server, strconv.Itoa(s.Port))
	if s.Stls != "" {
		stlsSni := s.StlsSni
		if stlsSni == "" {
			stlsSni = s.Server
		}
		frag, err := tlsx.ParseFragmentConfig(true, option)
		if err != nil {
			return nil, err
		}
		if parentDialer, err = shadowtls.WrapDialer(parentDialer, proxyAddr, s.Stls, shadowtls.Config{
			Password:       s.StlsPass,
			Sni:            stlsSni,
			Fingerprint:    option.EffectiveFingerprint(s.Fingerprint),
			ALPN:           s.ALPN,
			AllowInsecure:  s.AllowInsecure || option.AllowInsecure,
			StrictMode:     s.StlsStrict,
			PassthroughUdp: false,
			Fragment:       frag,
			TLS:            option.TLS,
		}); err != nil {
			return nil, err
		}
	} else if s.ObfsMode == "http" || s.ObfsMode == "tls" {
		obfsType, err := simpleobfs.NewObfsType(s.ObfsMode)
		if err != nil {
			return nil, err
		}
		host := s.ObfsHost
		if host == "" {
			if s.ObfsMode == "tls" {
				host = "cloudfront.net"
			} else {
				host = "bing.com"
			}
		}
		path := s.ObfsURI
		if path == "" {
			path = "/"
		}
		parentDialer = &simpleobfs.SimpleObfs{
			StatelessDialer: protocol.StatelessDialer{
				ParentDialer: parentDialer,
			},
			Addr:     proxyAddr,
			ObfsType: obfsType,
			Host:     host,
			Path:     path,
		}
	}

	var mode snellproto.V6Mode
	if s.Version == snellproto.Version6 {
		var err error
		mode, err = snellproto.ParseV6Mode(s.Mode)
		if err != nil {
			return nil, err
		}
	}
	return protocol.NewDialer("snell", parentDialer, protocol.Header{
		ProxyAddress: proxyAddr,
		Feature1: &snellproto.Config{
			Version: s.Version,
			PSK:     []byte(s.PSK),
			UserKey: []byte(s.UserKey),
			Mode:    mode,
			Reuse:   s.Reuse,
			MaxIdle: s.MaxIdle,
		},
	})
}
