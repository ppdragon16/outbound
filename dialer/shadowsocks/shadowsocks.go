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
	proxyAddr := net.JoinHostPort(s.Server, strconv.Itoa(s.Port))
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
			Addr:     proxyAddr,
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
					Host:           proxyAddr,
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
				Host:           proxyAddr,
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
					Addr:           proxyAddr,
					PassthroughUdp: true,
				}
			}
		default:
			return nil, fmt.Errorf("unsupported mode %v of plugin %v", s.Plugin.Opts.Obfs, s.Plugin.Name)
		}
	case "shadow-tls":
		sni := s.Plugin.Opts.Host
		if sni == "" {
			sni = s.Server
		}
		frag, err := tls.ParseFragmentConfig(true, option)
		if err != nil {
			return nil, err
		}
		parentDialer, err = shadowtls.WrapDialer(parentDialer, proxyAddr, s.Plugin.Opts.Version, shadowtls.Config{
			Password:       s.Plugin.Opts.Password,
			Sni:            sni,
			Fingerprint:    option.EffectiveFingerprint(s.Plugin.Opts.Fingerprint),
			ALPN:           dialer.SplitCSV(s.Plugin.Opts.Alpn),
			AllowInsecure:  s.Plugin.Opts.AllowInsecure || option.AllowInsecure,
			StrictMode:     s.Plugin.Opts.Strict,
			PassthroughUdp: true,
			Fragment:       frag,
			TLS:            option.TLS,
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
	case ciphers.IsStreamCipher(s.Cipher):
		typeName = "shadowsocks_stream"
	default:
		return nil, fmt.Errorf("unsupported shadowsocks encryption method: %v", s.Cipher)
	}
	dialer, err := protocol.NewDialer(typeName, parentDialer, protocol.Header{
		ProxyAddress: proxyAddr,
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
		// Re-encode raw userinfo before passing to url.Parse so passwords
		// containing '/', '?', '#', '%', or '@' (common in base64 SS-2022 PSKs)
		// are not truncated or percent-decoded. If a trailing "/?..." query
		// exists after a valid "@host:port", restrict the scan before "/?" so
		// query values containing "@host:port" are not mistaken for the server.
		searchArea := l
		if qIdx := strings.LastIndex(l, "/?"); qIdx > 0 {
			prefix := l[:qIdx]
			if pa := strings.LastIndexByte(prefix, '@'); pa > 0 {
				if cu, cerr := url.Parse("ss://x@" + prefix[pa+1:]); cerr == nil && cu.Hostname() != "" && cu.Port() != "" {
					searchArea = prefix
				}
			}
		}
		at := -1
		for i := len(searchArea) - 1; i > 0; i-- {
			if searchArea[i] != '@' {
				continue
			}
			if cu, cerr := url.Parse("ss://x@" + l[i+1:]); cerr == nil && cu.Hostname() != "" && cu.Port() != "" {
				at = i
				break
			}
		}
		if at > 0 {
			t = "ss://" + base64.RawURLEncoding.EncodeToString([]byte(l[:at])) + "@" + l[at+1:]
		} else {
			t = "ss://" + l
		}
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

func indexUnescaped(s string, sep byte) int {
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
		if s[i] == sep {
			return i
		}
	}
	return -1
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
	if i := indexUnescaped(field, '='); i >= 0 {
		return unescapeSip003(field[:i]), unescapeSip003(field[i+1:]), true
	}
	return unescapeSip003(field), "", false
}

func escapeSip003(s string) string {
	if !strings.ContainsAny(s, `\;=`) {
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
	for opts != "" {
		var field string
		if i := indexUnescaped(opts, ';'); i >= 0 {
			field, opts = opts[:i], opts[i+1:]
		} else {
			field, opts = opts, ""
		}
		k, v, hasEq := splitSip003KV(field)
		switch k {
		case "tls":
			if parseSip003Bool(v, hasEq) {
				sip003Opts.Tls = "tls"
			} else {
				sip003Opts.Tls = ""
			}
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
	sep := indexUnescaped(plugin, ';')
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
	var b strings.Builder
	b.WriteString(escapeSip003(s.Name))
	addKV := func(k, v string) {
		b.WriteByte(';')
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(escapeSip003(v))
	}
	if s.Name == "shadow-tls" {
		if s.Opts.Host != "" {
			addKV("host", s.Opts.Host)
		}
		if s.Opts.Password != "" {
			addKV("password", s.Opts.Password)
		}
		if s.Opts.Version != "" {
			addKV("version", s.Opts.Version)
		}
		if s.Opts.Fingerprint != "" {
			addKV("fp", s.Opts.Fingerprint)
		}
		if s.Opts.Alpn != "" {
			addKV("alpn", s.Opts.Alpn)
		}
		if s.Opts.Strict {
			b.WriteString(";strict=1")
		}
		if s.Opts.AllowInsecure {
			b.WriteString(";allowInsecure=1")
		}
		return b.String()
	}
	if s.Opts.Obfs != "" {
		addKV("obfs", s.Opts.Obfs)
	}
	if s.Opts.Host != "" {
		addKV("obfs-host", s.Opts.Host)
	}
	if s.Opts.Path != "" {
		addKV("obfs-uri", s.Opts.Path)
	}
	if s.Opts.Tls != "" {
		// Parsed as "tls" (a bare option); without this the round trip through
		// String() dropped it and the exported link lost TLS.
		b.WriteString(";tls")
	}
	if s.Opts.AllowInsecure {
		b.WriteString(";allowInsecure=1")
	}
	if s.Opts.NoMux {
		b.WriteString(";mux=0")
	}
	return b.String()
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
