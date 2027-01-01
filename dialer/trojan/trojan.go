package trojan

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/daeuniverse/outbound/transport/tls"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/common/tlscert"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/transport/grpc"
	"github.com/daeuniverse/outbound/transport/httpupgrade"
	"github.com/daeuniverse/outbound/transport/shadowtls"
	"github.com/daeuniverse/outbound/transport/smux"
	"github.com/daeuniverse/outbound/transport/ws"
)

func init() {
	dialer.FromLinkRegister("trojan", NewTrojan)
	dialer.FromLinkRegister("trojan-go", NewTrojan)
}

type Trojan struct {
	Name          string             `json:"name"`
	Server        string             `json:"server"`
	Port          int                `json:"port"`
	Password      string             `json:"password"`
	Sni           string             `json:"sni"`
	Type          string             `json:"type"`
	Encryption    string             `json:"encryption"`
	Host          string             `json:"host"`
	Path          string             `json:"path"`
	ServiceName   string             `json:"serviceName"`
	AllowInsecure bool               `json:"allowInsecure"`
	Protocol      string             `json:"protocol"`
	Security      string             `json:"security,omitempty"`
	Alpn          string             `json:"alpn,omitempty"`
	Fingerprint   string             `json:"fp,omitempty"`
	PublicKey     string             `json:"pbk,omitempty"`
	ShortId       string             `json:"sid,omitempty"`
	SpiderX       string             `json:"spx,omitempty"`
	Stls          string             `json:"stls,omitempty"`
	StlsPass      string             `json:"stlspass,omitempty"`
	StlsSni       string             `json:"stlsni,omitempty"`
	StlsStrict    bool               `json:"stlsstrict,omitempty"`
	Smux          dialer.SmuxOptions `json:"smux,omitzero"`
	ECH           ech.Options        `json:"ech,omitzero"`
}

func NewTrojan(link string) (dialer.Dialer, *dialer.Property, error) {
	s, err := ParseTrojanURL(link)
	if err != nil {
		return nil, nil, err
	}
	return s, &dialer.Property{
		Name:     s.Name,
		Address:  net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		Protocol: s.Protocol,
		Link:     s.ExportToURL(),
	}, nil
}

func (s *Trojan) Dialer(option *dialer.ExtraOption, parentDialer netproxy.Dialer) (netproxy.Dialer, error) {
	if option == nil {
		option = &dialer.ExtraOption{}
	}
	echOpts := dialer.ResolveECH(s.ECH, option)
	proxyAddr := net.JoinHostPort(s.Server, strconv.Itoa(s.Port))
	typ := strings.ToLower(s.Type)
	if typ == "websocket" {
		typ = "ws"
	}
	var err error
	isReality := strings.EqualFold(s.Security, "reality")
	isNone := strings.EqualFold(s.Security, "none")
	fp := option.EffectiveFingerprint(s.Fingerprint)
	if s.Stls != "" {
		stlsSni := s.StlsSni
		if stlsSni == "" {
			stlsSni = s.Sni
		}
		frag, err := tls.ParseFragmentConfig(true, option)
		if err != nil {
			return nil, err
		}
		var stlsTLS tlscert.Options
		if option != nil {
			if isNone {
				stlsTLS = option.TLS
			} else {
				stlsTLS = tlscert.Options{
					CA:                option.TLS.CA,
					CAPath:            option.TLS.CAPath,
					AppendSystemRoots: option.TLS.AppendSystemRoots,
				}
			}
		}
		if parentDialer, err = shadowtls.WrapDialer(parentDialer, proxyAddr, s.Stls, shadowtls.Config{
			Password:      s.StlsPass,
			Sni:           stlsSni,
			Fingerprint:   fp,
			AllowInsecure: s.AllowInsecure || option.AllowInsecure,
			StrictMode:    s.StlsStrict,
			Fragment:      frag,
			TLS:           stlsTLS,
		}); err != nil {
			return nil, err
		}
		option = option.WithoutTLSFragment()
	}
	if isReality {
		if fp == "" {
			fp = "chrome"
		}
		alpn := s.Alpn
		if alpn == "" && (typ == "ws" || typ == "httpupgrade") {
			alpn = "http/1.1"
		}
		if parentDialer, err = tls.NewRealityFromConfig(tls.RealityConfig{
			Host:        s.Server,
			ServerName:  s.Sni,
			ALPN:        dialer.SplitCSV(alpn),
			ShortID:     s.ShortId,
			PublicKey:   s.PublicKey,
			SpiderX:     s.SpiderX,
			Fingerprint: fp,
		}, parentDialer, option); err != nil {
			return nil, err
		}
	} else if !isNone {
		alpn := s.Alpn
		if typ == "ws" || typ == "httpupgrade" {
			alpn = "http/1.1"
		} else if typ == "grpc" {
			alpn = "h2"
		}
		tlsConfig := tls.TLSConfig{
			Host:          proxyAddr,
			Sni:           s.Sni,
			Alpn:          alpn,
			AllowInsecure: s.AllowInsecure || option.AllowInsecure,
			ECH:           echOpts,
		}
		if parentDialer, err = tlsConfig.Dialer(option.WithFingerprint(s.Fingerprint), parentDialer); err != nil {
			return nil, err
		}
	}
	// "tls,ws,ss,trojanc"
	switch typ {
	case "", "tcp", "original":
	case "ws":
		host := s.Host
		if host == "" {
			host = s.Server
		}
		wsOpt := *option
		wsOpt.TlsFragment = false
		if isReality || s.Fingerprint != "" {
			wsOpt.TlsImplementation = "utls"
			wsOpt.UtlsImitate = fp
		}
		ws := &ws.WsConfig{
			Scheme:        "ws",
			Host:          proxyAddr,
			Path:          s.Path,
			Hostname:      host,
			Sni:           s.Sni,
			AllowInsecure: s.AllowInsecure || option.AllowInsecure,
		}
		if parentDialer, err = ws.Dialer(&wsOpt, parentDialer); err != nil {
			return nil, err
		}
	case "grpc":
		serviceName := s.ServiceName
		if serviceName == "" {
			serviceName = "GunService"
		}
		parentDialer = &grpc.Dialer{
			StatelessDialer: protocol.StatelessDialer{
				ParentDialer: parentDialer,
			},
			ServiceName: serviceName,
			ServerName:  s.Sni,
			UserAgent:   tls.FingerprintUserAgent(fp),
			TLSHandled:  true,
		}
	case "httpupgrade":
		host := s.Host
		if host == "" {
			host = s.Server
		}
		httpUpgradeDialer, err := httpupgrade.NewFromConfig(httpupgrade.Config{
			Host: host,
			Path: s.Path,
		}, parentDialer, nil)
		if err != nil {
			return nil, err
		}
		parentDialer = httpUpgradeDialer.UseFingerprintName(fp)
	default:
		return nil, fmt.Errorf("%w: type: %v", dialer.UnexpectedFieldErr, s.Type)
	}
	if strings.HasPrefix(s.Encryption, "ss;") {
		fields := strings.SplitN(s.Encryption, ";", 3)
		if len(fields) != 3 {
			return nil, fmt.Errorf("invalid trojan ss encryption format: %q", s.Encryption)
		}
		if parentDialer, err = protocol.NewDialer("shadowsocks", parentDialer, protocol.Header{
			ProxyAddress: proxyAddr,
			Cipher:       fields[1],
			Password:     fields[2],
		}); err != nil {
			return nil, err
		}
	}
	d, err := protocol.NewDialer("trojanc", parentDialer, protocol.Header{
		ProxyAddress: proxyAddr,
		Password:     s.Password,
	})
	if err != nil {
		return nil, err
	}
	if s.Smux.Enabled {
		return smux.New(d, s.Smux)
	}
	return d, nil
}

func ParseTrojanURL(u string) (data *Trojan, err error) {
	//trojan://password@server:port#escape(remarks)
	t, err := url.Parse(u)
	if err != nil {
		err = fmt.Errorf("invalid trojan format")
		return
	}
	q := t.Query()
	allowInsecure := dialer.ParseAllowInsecure(q)
	sni := q.Get("peer")
	if sni == "" {
		sni = q.Get("sni")
	}
	if sni == "" {
		sni = t.Hostname()
	}
	port, err := strconv.Atoi(t.Port())
	if err != nil {
		return nil, dialer.InvalidParameterErr
	}
	echOpts, err := dialer.ParseECH(q)
	if err != nil {
		return nil, err
	}
	smuxOpts, err := dialer.ParseSmux(q, true)
	if err != nil {
		return nil, err
	}
	stls := dialer.ParseShadowTLS(q)
	data = &Trojan{
		Name:          t.Fragment,
		Server:        t.Hostname(),
		Port:          port,
		Password:      t.User.Username(),
		Sni:           sni,
		AllowInsecure: allowInsecure,
		Protocol:      "trojan",
		Security:      q.Get("security"),
		Alpn:          q.Get("alpn"),
		Fingerprint:   q.Get("fp"),
		PublicKey:     q.Get("pbk"),
		ShortId:       q.Get("sid"),
		SpiderX:       q.Get("spx"),
		Stls:          stls.Version,
		StlsPass:      stls.Pass,
		StlsSni:       stls.SNI,
		StlsStrict:    stls.Strict,
		Smux:          smuxOpts,
		ECH:           echOpts,
	}
	if q.Get("type") != "" {
		t.Scheme = "trojan-go"
	}
	if t.Scheme == "trojan-go" {
		data.Protocol = "trojan-go"
		data.Encryption = q.Get("encryption")
		data.Host = q.Get("host")
		data.Path = q.Get("path")
		data.Type = q.Get("type")
		data.ServiceName = q.Get("serviceName")
		if strings.EqualFold(data.Type, "grpc") && data.ServiceName == "" {
			data.ServiceName = data.Path
		}
	}
	return data, nil
}

func (t *Trojan) ExportToURL() string {
	u := &url.URL{
		Scheme:   "trojan",
		User:     url.User(t.Password),
		Host:     net.JoinHostPort(t.Server, strconv.Itoa(t.Port)),
		Fragment: t.Name,
	}
	q := u.Query()
	if t.AllowInsecure {
		q.Set("allowInsecure", "1")
	}
	common.SetValue(&q, "sni", t.Sni)
	if t.Security != "" && !strings.EqualFold(t.Security, "tls") {
		common.SetValue(&q, "security", t.Security)
	}
	common.SetValue(&q, "alpn", t.Alpn)
	common.SetValue(&q, "fp", t.Fingerprint)
	common.SetValue(&q, "pbk", t.PublicKey)
	common.SetValue(&q, "sid", t.ShortId)
	common.SetValue(&q, "spx", t.SpiderX)
	dialer.ExportShadowTLS(&q, dialer.ShadowTLSOptions{
		Version: t.Stls,
		Pass:    t.StlsPass,
		SNI:     t.StlsSni,
		Strict:  t.StlsStrict,
	}, t.Sni)
	dialer.ExportSmux(&q, t.Smux)
	dialer.ExportECH(&q, t.ECH)

	if t.Protocol == "trojan-go" {
		u.Scheme = "trojan-go"
		common.SetValue(&q, "host", t.Host)
		common.SetValue(&q, "encryption", t.Encryption)
		common.SetValue(&q, "type", t.Type)
		common.SetValue(&q, "path", t.Path)
		common.SetValue(&q, "serviceName", t.ServiceName)
	}
	u.RawQuery = q.Encode()
	return u.String()
}
