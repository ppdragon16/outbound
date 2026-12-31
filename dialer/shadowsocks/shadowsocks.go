package shadowsocks

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/uot"
	"github.com/daeuniverse/outbound/transport/mux"
	"github.com/daeuniverse/outbound/transport/shadowtls"
	"github.com/daeuniverse/outbound/transport/simpleobfs"
	"github.com/daeuniverse/outbound/transport/smux"
	"github.com/daeuniverse/outbound/transport/tls"
	"github.com/daeuniverse/outbound/transport/ws"
)

func init() {
	dialer.FromLinkRegister("shadowsocks", NewShadowsocksFromLink)
	dialer.FromLinkRegister("ss", NewShadowsocksFromLink)
}

type Shadowsocks struct {
	Name      string             `json:"name"`
	Server    string             `json:"server"`
	Port      int                `json:"port"`
	Password  string             `json:"password"`
	Cipher    string             `json:"cipher"`
	Plugin    Sip003             `json:"plugin"`
	UDP       bool               `json:"udp"`
	Multiplex bool               `json:"multiplex"`
	Smux      dialer.SmuxOptions `json:"smux,omitzero"`
	UoT       bool               `json:"uot,omitempty"`
	ECH       ech.Options        `json:"ech,omitzero"`
}

func NewShadowsocksFromLink(link string) (dialer.Dialer, *dialer.Property, error) {
	if len(link) < len("ss://") {
		return nil, nil, fmt.Errorf("%w: unrecognized ss address", dialer.InvalidParameterErr)
	}
	s, err := ParseSSURL(link)
	if err != nil {
		return nil, nil, err
	}
	return s, &dialer.Property{
		Name:     s.Name,
		Address:  net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		Protocol: "shadowsocks",
		Link:     s.ExportToURL(),
	}, nil
}

func (s *Shadowsocks) Dialer(option *dialer.ExtraOption, parentDialer netproxy.Dialer) (netproxy.Dialer, error) {
	if option == nil {
		option = &dialer.ExtraOption{}
	}
	var err error
	switch s.Plugin.Name {
	case "simple-obfs":
		obfsType, err := simpleobfs.NewObfsType(s.Plugin.Opts.Obfs)
		if err != nil {
			return nil, err
		}
		host := s.Plugin.Opts.Host
		if host == "" {
			host = "cloudflare.com"
		}
		parentDialer = &simpleobfs.SimpleObfs{
			StatelessDialer: protocol.StatelessDialer{
				ParentDialer: parentDialer,
			},
			Addr:     net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
			ObfsType: obfsType,
			Host:     host,
			Path:     s.Plugin.Opts.Path,
		}
	case "v2ray-plugin":
		// https://github.com/teddysun/v2ray-plugin
		switch s.Plugin.Opts.Obfs {
		case "", "websocket":
			if s.Plugin.Opts.Tls == "tls" {
				tlsConfig := tls.TLSConfig{
					Host:           net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
					Sni:            s.Plugin.Opts.Host,
					Alpn:           "http/1.1",
					AllowInsecure:  s.Plugin.Opts.AllowInsecure || option.AllowInsecure,
					PassthroughUdp: true,
					ECH:            dialer.ResolveECH(s.ECH, option),
				}
				if parentDialer, err = tlsConfig.Dialer(option, parentDialer); err != nil {
					return nil, err
				}
			}
			wsPath := s.Plugin.Opts.Path
			if wsPath == "" {
				wsPath = "/"
			}
			wsConfig := ws.WsConfig{
				Scheme:         "ws",
				Host:           net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
				Path:           wsPath,
				Hostname:       s.Plugin.Opts.Host,
				PassthroughUdp: true,
			}
			if parentDialer, err = wsConfig.Dialer(option, parentDialer); err != nil {
				return nil, err
			}
			if !s.Plugin.Opts.NoMux {
				parentDialer = &mux.Mux{
					StatelessDialer: protocol.StatelessDialer{
						ParentDialer: parentDialer,
					},
					Addr:           net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
					PassthroughUdp: true,
				}
			}
		default:
			return nil, fmt.Errorf("unsupported mode %v of plugin %v", s.Plugin.Opts.Obfs, s.Plugin.Name)
		}
	case "shadow-tls":
		version := 2
		if s.Plugin.Opts.Version != "" {
			v, err := strconv.Atoi(s.Plugin.Opts.Version)
			if err != nil {
				return nil, fmt.Errorf("parse shadow-tls version: %w", err)
			}
			version = v
		}
		sni := s.Plugin.Opts.Host
		if sni == "" {
			sni = s.Server
		}
		fp := s.Plugin.Opts.Fingerprint
		if fp == "" {
			fp = option.UtlsImitate
		}
		var alpn []string
		if s.Plugin.Opts.Alpn != "" {
			for _, part := range strings.Split(s.Plugin.Opts.Alpn, ",") {
				if p := strings.TrimSpace(part); p != "" {
					alpn = append(alpn, p)
				}
			}
		}
		frag, err := tls.ParseFragmentConfig(true, option)
		if err != nil {
			return nil, err
		}
		parentDialer, err = shadowtls.NewDialer(parentDialer, net.JoinHostPort(s.Server, strconv.Itoa(s.Port)), shadowtls.Config{
			Password:       s.Plugin.Opts.Password,
			Version:        version,
			Sni:            sni,
			Fingerprint:    fp,
			ALPN:           alpn,
			AllowInsecure:  s.Plugin.Opts.AllowInsecure || option.AllowInsecure,
			StrictMode:     s.Plugin.Opts.Strict,
			PassthroughUdp: true,
			Fragment:       frag,
		})
		if err != nil {
			return nil, err
		}
	case "":
	default:
		return nil, fmt.Errorf("unsupported shadowsocks plugin: %s", s.Plugin.Name)
	}

	var typeName string
	switch {
	case ciphers.AeadCiphersConf[s.Cipher] != nil:
		typeName = "shadowsocks"
	case ciphers.Aead2022CiphersConf[s.Cipher] != nil:
		typeName = "shadowsocks_2022"
	default:
		switch s.Cipher {
		case "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-ofb", "aes-192-ofb", "aes-256-ofb", "des-cfb", "bf-cfb", "cast5-cfb", "rc4-md5", "rc4-md5-6", "chacha20", "chacha20-ietf", "salsa20", "camellia-128-cfb", "camellia-192-cfb", "camellia-256-cfb", "idea-cfb", "rc2-cfb", "seed-cfb", "rc4", "none", "plain":
			typeName = "shadowsocks_stream"
		default:
			return nil, fmt.Errorf("unsupported shadowsocks encryption method: %v", s.Cipher)
		}
	}
	dialer, err := protocol.NewDialer(typeName, parentDialer, protocol.Header{
		ProxyAddress: net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		Cipher:       s.Cipher,
		Password:     s.Password,
	})
	if err != nil {
		return nil, err
	}
	if s.Smux.Enabled || s.Multiplex {
		opts := s.Smux
		if !opts.Enabled {
			opts.Enabled = true
		}
		if dialer, err = smux.New(dialer, opts); err != nil {
			return nil, err
		}
	} else if s.UoT {
		dialer = uot.WrapDialer(dialer)
	}
	return dialer, nil
}

func ParseSSURL(ssurl string) (data *Shadowsocks, err error) {
	var parseErr error
	// parse attempts to parse ss:// links
	parse := func(content string) (v *Shadowsocks, ok bool) {
		// semicolon is not allowed in query, otherwise u.Query() will return empty map.
		content = strings.Replace(content, ";", "%3B", -1)
		// try to parse in the format of ss://BASE64(method:password)@server:port/?plugin=xxxx#name
		u, err := url.Parse(content)
		if err != nil {
			return nil, false
		}
		if u.User == nil {
			return nil, false
		}
		var cipher, password string
		if pwd, hasPwd := u.User.Password(); hasPwd {
			cipher = u.User.Username()
			password = pwd
		} else {
			user := u.User.Username()
			decoded, derr := common.Base64UrlDecode(user)
			if derr != nil {
				decoded, _ = common.Base64StdDecode(user)
			}
			var okCut bool
			cipher, password, okCut = strings.Cut(decoded, ":")
			if !okCut {
				return nil, false
			}
		}
		var sip003 Sip003
		q := u.Query()
		if plugin := q.Get("plugin"); len(plugin) > 0 {
			sip003 = ParseSip003(plugin)
		}
		port, err := strconv.Atoi(u.Port())
		if err != nil {
			return nil, false
		}
		echOpts, perr := dialer.ParseECH(q)
		if perr != nil {
			parseErr = perr
			return nil, false
		}
		smuxOpts, serr := dialer.ParseSmux(q, true)
		if serr != nil {
			parseErr = serr
			return nil, false
		}
		uotEnabled := dialer.ParseBoolQuery(q, "uot", "udp_over_tcp", "udp-over-tcp")
		ss := Shadowsocks{
			Cipher:    strings.ToLower(cipher),
			Password:  password,
			Server:    u.Hostname(),
			Port:      port,
			Name:      u.Fragment,
			Plugin:    sip003,
			UDP:       sip003.Name == "" || uotEnabled,
			Multiplex: smuxOpts.Enabled,
			Smux:      smuxOpts,
			UoT:       uotEnabled,
			ECH:       echOpts,
		}
		return &ss, true
	}
	var (
		v  *Shadowsocks
		ok bool
	)
	content := ssurl
	// try to parse the ss:// link, if it fails, base64 decode first
	if v, ok = parse(content); !ok {
		if parseErr != nil {
			return nil, parseErr
		}
		// 进行base64解码，并unmarshal到VmessInfo上
		_, t, hasScheme := strings.Cut(content, "://")
		if !hasScheme {
			return nil, fmt.Errorf("%w: unrecognized ss address", dialer.InvalidParameterErr)
		}
		var l, r string
		if ind := strings.Index(t, "#"); ind > -1 {
			l = t[:ind]
			r = t[ind+1:]
		} else {
			l = t
		}
		l, err = common.Base64StdDecode(l)
		if err != nil {
			l, err = common.Base64UrlDecode(l)
			if err != nil {
				return
			}
		}
		t = "ss://" + l
		if len(r) > 0 {
			t += "#" + r
		}
		v, ok = parse(t)
	}
	if !ok {
		if parseErr != nil {
			return nil, parseErr
		}
		return nil, fmt.Errorf("%w: unrecognized ss address", dialer.InvalidParameterErr)
	}
	return v, nil
}

type Sip003 struct {
	Name string     `json:"name"`
	Opts Sip003Opts `json:"opts"`
}
type Sip003Opts struct {
	Tls           string `json:"tls"`  // for v2ray-plugin
	Obfs          string `json:"obfs"` // mode for v2ray-plugin
	Host          string `json:"host"`
	Path          string `json:"uri"`
	NoMux         bool   `json:"no_mux,omitempty"`        // mux=0 for v2ray-plugin
	Password      string `json:"password,omitempty"`      // for shadow-tls
	Version       string `json:"version,omitempty"`       // for shadow-tls ("2" or "3")
	Fingerprint   string `json:"fp,omitempty"`            // for shadow-tls
	Alpn          string `json:"alpn,omitempty"`          // for shadow-tls (comma-separated)
	Strict        bool   `json:"strict,omitempty"`        // for shadow-tls v3 strict mode
	AllowInsecure bool   `json:"allowInsecure,omitempty"` // for shadow-tls
}

func parseSip003Bool(v string, hasEq bool) bool {
	if !hasEq {
		return true
	}
	b, _ := strconv.ParseBool(v)
	return b
}

func splitSip003(s string) []string {
	var parts []string
	start := 0
	escaped := false
	for i := 0; i < len(s); i++ {
		if escaped {
			escaped = false
			continue
		}
		if s[i] == '\\' {
			escaped = true
			continue
		}
		if s[i] == ';' {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func unescapeSip003(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func splitSip003KV(field string) (k, v string, hasEq bool) {
	escaped := false
	for i := 0; i < len(field); i++ {
		if escaped {
			escaped = false
			continue
		}
		if field[i] == '\\' {
			escaped = true
			continue
		}
		if field[i] == '=' {
			return unescapeSip003(field[:i]), unescapeSip003(field[i+1:]), true
		}
	}
	return unescapeSip003(field), "", false
}

func escapeSip003(s string) string {
	if !strings.ContainsAny(s, `\;=` ) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', ';', '=':
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func ParseSip003Opts(opts string) Sip003Opts {
	var sip003Opts Sip003Opts
	fields := splitSip003(opts)
	for i := range fields {
		k, v, hasEq := splitSip003KV(fields[i])
		switch k {
		case "tls":
			sip003Opts.Tls = "tls"
		case "obfs", "mode":
			sip003Opts.Obfs = v
		case "obfs-path", "obfs-uri", "path":
			if !strings.HasPrefix(v, "/") {
				// A plugin path without a leading slash must get one prepended:
				// appending turned "ws" into "ws/" and then reached the plugin
				// as a single-segment path.
				v = "/" + v
			}
			sip003Opts.Path = v
		case "obfs-host", "host", "sni":
			sip003Opts.Host = v
		case "password", "pass":
			sip003Opts.Password = v
		case "version", "v":
			sip003Opts.Version = v
		case "fp", "fingerprint", "client-fingerprint":
			sip003Opts.Fingerprint = v
		case "alpn":
			sip003Opts.Alpn = v
		case "strict", "strict-mode", "strict_mode":
			sip003Opts.Strict = parseSip003Bool(v, hasEq)
		case "allowInsecure", "allow_insecure", "allowinsecure", "insecure", "skip-cert-verify":
			sip003Opts.AllowInsecure = parseSip003Bool(v, hasEq)
		case "mux":
			if b, err := strconv.ParseBool(v); err == nil {
				sip003Opts.NoMux = !b
			} else if n, err := strconv.Atoi(v); err == nil {
				sip003Opts.NoMux = n <= 0
			}
		}
	}
	return sip003Opts
}
func ParseSip003(plugin string) Sip003 {
	var sip003 Sip003
	var name, opts string
	escaped := false
	sep := -1
	for i := 0; i < len(plugin); i++ {
		if escaped {
			escaped = false
			continue
		}
		if plugin[i] == '\\' {
			escaped = true
			continue
		}
		if plugin[i] == ';' {
			sep = i
			break
		}
	}
	if sep >= 0 {
		name = unescapeSip003(plugin[:sep])
		opts = plugin[sep+1:]
	} else {
		name = unescapeSip003(plugin)
	}
	switch strings.ToLower(name) {
	case "obfs-local", "simpleobfs", "obfs":
		sip003.Name = "simple-obfs"
	case "shadow-tls", "shadowtls":
		sip003.Name = "shadow-tls"
	default:
		sip003.Name = name
	}
	if sep >= 0 {
		sip003.Opts = ParseSip003Opts(opts)
	}
	return sip003
}

func (s *Sip003) String() string {
	if s.Name == "shadow-tls" {
		list := []string{escapeSip003(s.Name)}
		if s.Opts.Host != "" {
			list = append(list, "host="+escapeSip003(s.Opts.Host))
		}
		if s.Opts.Password != "" {
			list = append(list, "password="+escapeSip003(s.Opts.Password))
		}
		if s.Opts.Version != "" {
			list = append(list, "version="+escapeSip003(s.Opts.Version))
		}
		if s.Opts.Fingerprint != "" {
			list = append(list, "fp="+escapeSip003(s.Opts.Fingerprint))
		}
		if s.Opts.Alpn != "" {
			list = append(list, "alpn="+escapeSip003(s.Opts.Alpn))
		}
		if s.Opts.Strict {
			list = append(list, "strict=1")
		}
		if s.Opts.AllowInsecure {
			list = append(list, "allowInsecure=1")
		}
		return strings.Join(list, ";")
	}
	list := []string{escapeSip003(s.Name)}
	if s.Opts.Obfs != "" {
		list = append(list, "obfs="+escapeSip003(s.Opts.Obfs))
	}
	if s.Opts.Host != "" {
		list = append(list, "obfs-host="+escapeSip003(s.Opts.Host))
	}
	if s.Opts.Path != "" {
		list = append(list, "obfs-uri="+escapeSip003(s.Opts.Path))
	}
	if s.Opts.Tls != "" {
		// Parsed as "tls" (a bare option); without this the round trip through
		// String() dropped it and the exported link lost TLS.
		list = append(list, "tls")
	}
	if s.Opts.AllowInsecure {
		list = append(list, "allowInsecure=1")
	}
	if s.Opts.NoMux {
		list = append(list, "mux=0")
	}
	return strings.Join(list, ";")
}

func (s *Shadowsocks) ExportToURL() string {
	// sip002
	u := &url.URL{
		Scheme: "ss",
		// RawURLEncoding, not TrimSuffix: padding may be one OR two '=', and
		// trimming a single one left an invalid SIP002 userinfo for some pairs.
		User:     url.User(base64.RawURLEncoding.EncodeToString([]byte(s.Cipher + ":" + s.Password))),
		Host:     net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		Fragment: s.Name,
	}
	q := url.Values{}
	if s.Plugin.Name != "" {
		q.Set("plugin", s.Plugin.String())
	}
	if s.Smux.Enabled {
		dialer.ExportSmux(&q, s.Smux)
	} else if s.Multiplex {
		q.Set("multiplex", "1")
	}
	if s.UoT {
		q.Set("uot", "1")
	}
	dialer.ExportECH(&q, s.ECH)
	if len(q) > 0 {
		u.RawQuery = q.Encode()
	}
	return u.String()
}
