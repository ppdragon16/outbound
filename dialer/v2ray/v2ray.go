package v2ray

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/common/tlscert"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/http"
	"github.com/daeuniverse/outbound/transport/grpc"
	"github.com/daeuniverse/outbound/transport/httpupgrade"
	"github.com/daeuniverse/outbound/transport/meek"
	"github.com/daeuniverse/outbound/transport/mux"
	"github.com/daeuniverse/outbound/transport/shadowtls"
	"github.com/daeuniverse/outbound/transport/smux"
	"github.com/daeuniverse/outbound/transport/tls"
	"github.com/daeuniverse/outbound/transport/ws"
	"github.com/daeuniverse/outbound/transport/xhttp"
)

func init() {
	dialer.FromLinkRegister("vmess", NewV2Ray)
	dialer.FromLinkRegister("vless", NewV2Ray)
}

type V2Ray struct {
	Ps                  string         `json:"ps"`
	Add                 string         `json:"add"`
	Port                FlexibleString `json:"port"`
	ID                  string         `json:"id"`
	Aid                 FlexibleString `json:"aid"`
	Net                 string         `json:"net"`
	Type                string         `json:"type"`
	Host                string         `json:"host"`
	SNI                 string         `json:"sni"`
	Path                string         `json:"path"`
	TLS                 string         `json:"tls"`
	Flow                string         `json:"flow,omitempty"`
	Encryption          string         `json:"encryption,omitempty"`
	PacketEncoding      string         `json:"packetEncoding,omitempty"`
	MaxEarlyData        FlexibleInt    `json:"ed,omitempty"`
	EarlyDataHeaderName string         `json:"eh,omitempty"`
	Stls                string         `json:"stls,omitempty"`
	StlsPass            string         `json:"stlspass,omitempty"`
	StlsSni             string         `json:"stlsni,omitempty"`
	StlsStrict          FlexibleBool   `json:"stlsstrict,omitempty"`
	Alpn                string         `json:"alpn,omitempty"`
	AllowInsecure       FlexibleBool   `json:"allowInsecure"`
	Fingerprint         string         `json:"fp,omitempty"`
	PublicKey           string         `json:"pbk,omitempty"`
	ShortId             string         `json:"sid,omitempty"`
	SpiderX             string         `json:"spx,omitempty"`
	V                   string         `json:"v"`
	Protocol            string         `json:"protocol"`
	Mux                 FlexibleBool   `json:"mux,omitempty"`
	MuxConcurrency      FlexibleInt    `json:"muxConcurrency,omitempty"`
	MuxIdleTimeout      FlexibleInt    `json:"muxIdleTimeout,omitempty"`
	MuxMinSpare         FlexibleInt    `json:"muxMinSpare,omitempty"`
	MuxMaxDialing       FlexibleInt    `json:"muxMaxDialing,omitempty"`
	Smux                FlexibleBool   `json:"smux,omitempty"`
	SmuxProtocol        string         `json:"smux_protocol,omitempty"`
	SmuxPadding         FlexibleBool   `json:"smux_padding,omitempty"`
	SmuxBrutal          FlexibleBool   `json:"smux_brutal,omitempty"`
	SmuxBrutalUp        string         `json:"brutal_up,omitempty"`
	SmuxBrutalDown      string         `json:"brutal_down,omitempty"`
	ECH                 ech.Options    `json:"ech,omitzero"`
	Mode                string         `json:"mode,omitempty"`
	Extra               string         `json:"extra,omitempty"`
}

func NewV2Ray(link string) (dialer.Dialer, *dialer.Property, error) {
	var (
		s   *V2Ray
		err error
	)
	scheme, _, ok := strings.Cut(link, "://")
	if !ok {
		return nil, nil, dialer.InvalidParameterErr
	}
	switch strings.ToLower(scheme) {
	case "vmess":
		s, err = ParseVmessURL(link)
		if err != nil {
			return nil, nil, err
		}
		if s.Aid != "0" && s.Aid != "" {
			return nil, nil, fmt.Errorf("%w: aid: %v, we only support AEAD encryption", dialer.UnexpectedFieldErr, s.Aid)
		}
	case "vless":
		s, err = ParseVlessURL(link)
		if err != nil {
			return nil, nil, err
		}
	default:
		return nil, nil, dialer.InvalidParameterErr
	}
	return s, &dialer.Property{
		Name:     s.Ps,
		Address:  net.JoinHostPort(s.Add, string(s.Port)),
		Protocol: s.Protocol,
		Link:     s.ExportToURL(),
	}, nil
}

func (s *V2Ray) Dialer(option *dialer.ExtraOption, nextDialer netproxy.Dialer) (netproxy.Dialer, error) {
	if option == nil {
		option = &dialer.ExtraOption{}
	}
	d := nextDialer
	var err error
	switch s.Protocol {
	case "vmess", "vless":
	default:
		return nil, fmt.Errorf("V2Ray.Dialer: unexpected protocol: %v", s.Protocol)
	}

	security := strings.ToLower(strings.TrimSpace(s.TLS))
	proxyAddr := net.JoinHostPort(s.Add, string(s.Port))
	netType := strings.ToLower(s.Net)
	switch security {
	case "", "none", "tls", "reality":
	case "utls":
		if netType != "meek" {
			return nil, fmt.Errorf("%w: security: %v", dialer.UnexpectedFieldErr, s.TLS)
		}
	default:
		return nil, fmt.Errorf("%w: security: %v", dialer.UnexpectedFieldErr, s.TLS)
	}

	// ShadowTLS v2/v3 is a middle layer: it wraps the raw tcp dialer so the
	// whole transport stack (tls/ws/grpc/...) and the protocol ride inside
	// its authenticated stream.
	if s.Stls != "" {
		if netType != "tcp" {
			return nil, fmt.Errorf("shadow-tls only supports tcp transport, got %v", s.Net)
		}
		sni := s.StlsSni
		if sni == "" {
			sni = s.SNI
		}
		if sni == "" {
			sni = s.Add
		}
		frag, err := tls.ParseFragmentConfig(true, option)
		if err != nil {
			return nil, err
		}
		var stlsTLS tlscert.Options
		if option != nil {
			if security == "" || security == "none" {
				stlsTLS = option.TLS
			} else {
				stlsTLS = tlscert.Options{
					CA:                option.TLS.CA,
					CAPath:            option.TLS.CAPath,
					AppendSystemRoots: option.TLS.AppendSystemRoots,
				}
			}
		}
		d, err = shadowtls.WrapDialer(d, proxyAddr, s.Stls, shadowtls.Config{
			Password:      s.StlsPass,
			Sni:           sni,
			Fingerprint:   option.EffectiveFingerprint(s.Fingerprint),
			AllowInsecure: bool(s.AllowInsecure) || option.AllowInsecure,
			StrictMode:    bool(s.StlsStrict),
			Fragment:      frag,
			TLS:           stlsTLS,
		})
		if err != nil {
			return nil, err
		}
		option = option.WithoutTLSFragment()
	}

	echOpts := dialer.ResolveECH(s.ECH, option)

	switch netType {
	case "ws", "websocket":
		scheme := "ws"
		sni := s.effectiveSNI()
		var wsECH ech.Options
		wsOpt := option.WithFingerprint(s.Fingerprint)
		switch security {
		case "reality":
			alpn := s.Alpn
			if alpn == "" {
				alpn = "http/1.1"
			}
			d, err = s.buildRealityDialer(d, option, alpn)
			if err != nil {
				return nil, err
			}
			// ws sits above REALITY: disable fragment so it does not double-wrap
			// and keep matching browser headers via UtlsImitate.
			wsOptCopy := *wsOpt
			wsOptCopy.TlsFragment = false
			wsOptCopy.TlsImplementation = "utls"
			if fp := option.EffectiveFingerprint(s.Fingerprint); fp != "" {
				wsOptCopy.UtlsImitate = fp
			} else {
				wsOptCopy.UtlsImitate = "chrome"
			}
			wsOpt = &wsOptCopy
		case "tls":
			scheme = "wss"
			wsECH = echOpts
		}
		wsConfig := &ws.WsConfig{
			Scheme:              scheme,
			Host:                proxyAddr,
			Path:                s.Path,
			Hostname:            s.Host,
			Alpn:                s.Alpn,
			Sni:                 sni,
			AllowInsecure:       bool(s.AllowInsecure) || option.AllowInsecure,
			MaxEarlyData:        int(s.MaxEarlyData),
			EarlyDataHeaderName: s.EarlyDataHeaderName,
			ECH:                 wsECH,
		}
		d, err = wsConfig.Dialer(wsOpt, d)
		if err != nil {
			return nil, err
		}
	case "tcp":
		if security == "tls" || security == "reality" {
			sni := s.effectiveSNI()
			if security == "reality" {
				d, err = s.buildRealityDialer(d, option, s.Alpn)
			} else {
				tlsConfig := &tls.TLSConfig{
					Host:          proxyAddr,
					Sni:           sni,
					Alpn:          s.Alpn,
					AllowInsecure: bool(s.AllowInsecure) || option.AllowInsecure,
					ECH:           echOpts,
				}
				d, err = tlsConfig.Dialer(option.WithFingerprint(s.Fingerprint), d)
			}
			if err != nil {
				return nil, err
			}
		}
		if s.Type != "none" && s.Type != "" {
			return nil, fmt.Errorf("%w: type: %v", dialer.UnexpectedFieldErr, s.Type)
		}
	case "grpc":
		sni := s.effectiveSNI()
		serviceName := s.Path
		if serviceName == "" {
			serviceName = "GunService"
		}
		fp := option.EffectiveFingerprint(s.Fingerprint)
		if security == "reality" {
			if fp == "" {
				fp = "chrome"
			}
			d, err = s.buildRealityDialer(d, option, s.Alpn)
			if err != nil {
				return nil, err
			}
		} else {
			// Legacy behavior: gRPC always enables TLS even when security is omitted.
			tlsConfig := &tls.TLSConfig{
				Host:          proxyAddr,
				Sni:           sni,
				Alpn:          "h2",
				AllowInsecure: bool(s.AllowInsecure) || option.AllowInsecure,
				ECH:           echOpts,
			}
			d, err = tlsConfig.Dialer(option.WithFingerprint(s.Fingerprint), d)
			if err != nil {
				return nil, err
			}
		}
		d = &grpc.Dialer{
			StatelessDialer: protocol.StatelessDialer{ParentDialer: d},
			ServiceName:     serviceName,
			ServerName:      sni,
			UserAgent:       tls.FingerprintUserAgent(fp),
			TLSHandled:      true,
		}
	case "http", "http2", "h2":
		sni := s.effectiveSNI()
		if sni == "" {
			sni = s.Add
		}
		httpOpt := option
		cfg := http.Config{
			Addr:          proxyAddr,
			Transport:     true,
			Host:          s.Host,
			Path:          s.Path,
			SNI:           sni,
			ALPN:          s.Alpn,
			AllowInsecure: bool(s.AllowInsecure) || option.AllowInsecure,
		}
		switch security {
		case "reality":
			cfg.HTTPS = true
			cfg.TLSWrapped = true
			d, err = s.buildRealityDialer(d, option, s.Alpn)
			if err != nil {
				return nil, err
			}
		case "tls":
			cfg.HTTPS = true
			httpOpt = option.WithFingerprint(s.Fingerprint)
			cfg.ECH = echOpts
		}
		d, err = http.NewFromConfig(cfg, httpOpt, d)
		if err != nil {
			return nil, err
		}
	case "meek":
		if strings.HasPrefix(s.Path, "https://") && security != "tls" && security != "utls" {
			return nil, fmt.Errorf("%w: meek: tls should be enabled", dialer.InvalidParameterErr)
		}
		d, err = meek.NewFromConfig(meek.Config{
			Host:          s.Add,
			URL:           s.Path,
			ALPN:          dialer.SplitCSV(s.Alpn),
			ServerName:    s.SNI,
			AllowInsecure: bool(s.AllowInsecure) || option.AllowInsecure,
			ECH:           echOpts,
			TLS:           option.TLS,
		}, d)
		if err != nil {
			return nil, err
		}
	case "httpupgrade":
		var upgradeOpt *dialer.ExtraOption
		sni := s.effectiveSNI()
		host := s.Host
		if host == "" {
			host = s.Add
		}
		cfg := httpupgrade.Config{
			Host:          host,
			Path:          s.Path,
			ServerName:    sni,
			AllowInsecure: bool(s.AllowInsecure) || option.AllowInsecure,
		}
		upgradeFP := option.EffectiveFingerprint(s.Fingerprint)
		switch security {
		case "reality":
			alpn := s.Alpn
			if alpn == "" {
				alpn = "http/1.1"
			}
			if upgradeFP == "" {
				upgradeFP = "chrome"
			}
			d, err = s.buildRealityDialer(d, option, alpn)
			if err != nil {
				return nil, err
			}
		case "tls":
			cfg.HTTPS = true
			upgradeOpt = option.WithFingerprint(s.Fingerprint)
			cfg.ECH = echOpts
		}
		httpUpgradeDialer, err := httpupgrade.NewFromConfig(cfg, d, upgradeOpt)
		if err != nil {
			return nil, err
		}
		d = httpUpgradeDialer.UseFingerprintName(upgradeFP)
	case "xhttp", "splithttp":
		d, err = s.buildXHTTPDialer(d, option, echOpts)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: network: %v", dialer.UnexpectedFieldErr, s.Net)
	}

	var flags protocol.Flags
	if s.Mux && !s.Smux {
		flags |= protocol.Flags_VLess_TcpMux
	}
	if s.PacketEncoding != "" {
		switch strings.ToLower(s.PacketEncoding) {
		case "xudp":
			if s.Protocol != "vless" {
				return nil, fmt.Errorf("%w: packet_encoding=xudp is only supported for vless", dialer.UnexpectedFieldErr)
			}
			flags |= protocol.Flags_VLess_UseXUDP
		case "packetaddr":
			if s.Protocol == "vless" {
				flags |= protocol.Flags_VLess_UsePacketAddr
			} else {
				flags |= protocol.Flags_VMess_UsePacketAddr
			}
		default:
			return nil, fmt.Errorf("%w: packet_encoding: %v", dialer.UnexpectedFieldErr, s.PacketEncoding)
		}
	}
	if d, err = protocol.NewDialer(s.Protocol, d, protocol.Header{
		ProxyAddress: proxyAddr,
		Cipher:       getAutoCipher(),
		Password:     s.ID,
		Feature1:     s.Flow,
		Feature2:     s.Encryption,
		Flags:        flags,
	}); err != nil {
		return nil, err
	}
	if s.Smux || s.Mux {
		mode := "mux"
		if s.Smux {
			mode = "smux"
		}
		if s.Flow != "" {
			return nil, fmt.Errorf("%s is incompatible with flow: %s", mode, s.Flow)
		}
		concurrency := int(s.MuxConcurrency)
		if concurrency <= 0 {
			concurrency = 8
		}
		idleTimeout := int(s.MuxIdleTimeout)
		if idleTimeout <= 0 {
			idleTimeout = 300
		}
		if s.Smux {
			return smux.New(d, dialer.SmuxOptions{
				Enabled:     true,
				Protocol:    s.SmuxProtocol,
				Padding:     bool(s.SmuxPadding),
				Concurrency: concurrency,
				IdleTimeout: idleTimeout,
				MinSpare:    int(s.MuxMinSpare),
				MaxDialing:  int(s.MuxMaxDialing),
				Brutal:      bool(s.SmuxBrutal),
				BrutalUp:    s.SmuxBrutalUp,
				BrutalDown:  s.SmuxBrutalDown,
			})
		}
		return &mux.Mux{
			StatelessDialer: protocol.StatelessDialer{ParentDialer: d},
			Addr:            proxyAddr,
			PassthroughUdp:  true,
			Concurrency:     concurrency,
			IdleTimeout:     time.Duration(idleTimeout) * time.Second,
		}, nil
	}
	return d, nil
}

func (s *V2Ray) parseMuxQuery(q url.Values) error {
	s.Mux = FlexibleBool(dialer.ParseBoolQuery(q, "mux", "multiplex"))
	opts, err := dialer.ParseSmux(q, false)
	if err != nil {
		return err
	}
	s.Smux = FlexibleBool(opts.Enabled)
	s.SmuxProtocol = opts.Protocol
	s.SmuxPadding = FlexibleBool(opts.Padding)
	s.SmuxBrutal = FlexibleBool(opts.Brutal)
	s.SmuxBrutalUp = opts.BrutalUp
	s.SmuxBrutalDown = opts.BrutalDown
	if opts.Concurrency > 0 {
		s.MuxConcurrency = FlexibleInt(opts.Concurrency)
	}
	if opts.IdleTimeout > 0 {
		s.MuxIdleTimeout = FlexibleInt(opts.IdleTimeout)
	}
	if opts.MinSpare > 0 {
		s.MuxMinSpare = FlexibleInt(opts.MinSpare)
	}
	if opts.MaxDialing > 0 {
		s.MuxMaxDialing = FlexibleInt(opts.MaxDialing)
	}
	return nil
}

func ParseVlessURL(vless string) (data *V2Ray, err error) {
	u, err := url.Parse(vless)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	echOpts, err := dialer.ParseECH(q)
	if err != nil {
		return nil, err
	}
	maxED, edHeader := dialer.ParseEarlyDataParams(q)
	stls := dialer.ParseShadowTLS(q)
	data = &V2Ray{
		Ps:                  u.Fragment,
		Add:                 u.Hostname(),
		Port:                FlexibleString(u.Port()),
		ID:                  u.User.Username(),
		Net:                 q.Get("type"),
		Type:                q.Get("headerType"),
		Host:                q.Get("host"),
		SNI:                 dialer.FirstNonEmptyQuery(q, "peer", "sni"),
		Path:                q.Get("path"),
		TLS:                 q.Get("security"),
		Flow:                q.Get("flow"),
		Encryption:          q.Get("encryption"),
		PacketEncoding:      dialer.FirstNonEmptyQuery(q, "packet_encoding", "packetEncoding"),
		MaxEarlyData:        FlexibleInt(maxED),
		EarlyDataHeaderName: edHeader,
		Stls:                stls.Version,
		StlsPass:            stls.Pass,
		StlsSni:             stls.SNI,
		StlsStrict:          FlexibleBool(stls.Strict),
		Alpn:                q.Get("alpn"),
		AllowInsecure:       FlexibleBool(dialer.ParseAllowInsecure(q)),
		Fingerprint:         q.Get("fp"),
		PublicKey:           q.Get("pbk"),
		ShortId:             q.Get("sid"),
		SpiderX:             q.Get("spx"),
		V:                   "2",
		Protocol:            "vless",
		ECH:                 echOpts,
		Mode:                q.Get("mode"),
		Extra:               q.Get("extra"),
	}
	if err := data.parseMuxQuery(q); err != nil {
		return nil, err
	}
	if data.Net == "" {
		data.Net = "tcp"
	}
	if isXHTTPNet(data.Net) && data.Extra != "" {
		if _, err := xhttp.ParseExtraJSON(data.Extra); err != nil {
			return nil, fmt.Errorf("%w: %v", dialer.InvalidParameterErr, err)
		}
	}
	// Share links are hand-written often enough that the transport name case
	// cannot be trusted: "GRPC"/"MEEK" used to fall through and lose the
	// service name / url they carry.
	if strings.EqualFold(data.Net, "grpc") {
		data.Path = q.Get("serviceName")
	}
	if strings.EqualFold(data.Net, "meek") {
		data.Path = q.Get("url")
	}
	if data.Type == "" {
		data.Type = "none"
	}
	if data.TLS == "" {
		data.TLS = "none"
	}
	if strings.EqualFold(data.Net, "mkcp") || strings.EqualFold(data.Net, "kcp") {
		data.Path = q.Get("seed")
	}
	return data, nil
}

func ParseVmessURL(vmess string) (data *V2Ray, err error) {
	var info V2Ray
	scheme, body, ok := strings.Cut(vmess, "://")
	if !ok || !strings.EqualFold(scheme, "vmess") {
		return nil, fmt.Errorf("%w: unrecognized vmess address", dialer.InvalidParameterErr)
	}
	// perform base64 decoding and unmarshal to VmessInfo
	raw, err := common.Base64StdDecode(body)
	if err != nil {
		raw, err = common.Base64UrlDecode(body)
	}
	if err != nil {
		// not in json format, try to resolve as vmess://BASE64(Security:ID@Add:Port)?remarks=Ps&obfsParam=Host&Path=Path&obfs=Net&tls=TLS
		var u *url.URL
		u, err = url.Parse(vmess)
		if err != nil {
			return
		}
		s, _, _ := strings.Cut(body, "?")
		s, _, _ = strings.Cut(s, "#")
		s, err = common.Base64StdDecode(s)
		if err != nil {
			s, _ = common.Base64UrlDecode(s)
		}
		legacyID, legacyAdd, legacyPort, okLegacy := parseVMessLegacy(s)
		if !okLegacy {
			err = fmt.Errorf("unrecognized vmess address")
			return
		}
		q := u.Query()
		ps := dialer.FirstNonEmptyQuery(q, "remarks", "remark")
		obfs := q.Get("obfs")
		obfsParam := q.Get("obfsParam")
		path := q.Get("path")
		var host string
		if obfs == "kcp" || obfs == "mkcp" {
			if obfsParam != "" {
				path = jsonStringField([]byte(obfsParam), "seed")
			}
		} else if obfsParam != "" {
			host = jsonStringField([]byte(obfsParam), "host")
		}
		aid := dialer.FirstNonEmptyQuery(q, "alterId", "aid")
		sni := dialer.FirstNonEmptyQuery(q, "peer", "sni")
		tlsMode := ""
		if dialer.ParseBoolQuery(q, "tls") || strings.EqualFold(q.Get("tls"), "tls") || strings.EqualFold(q.Get("security"), "tls") {
			tlsMode = "tls"
		}
		isReality := strings.EqualFold(q.Get("security"), "reality") || strings.EqualFold(q.Get("tls"), "reality")
		if isReality {
			tlsMode = "reality"
		}
		echOpts, echErr := dialer.ParseECH(q)
		if echErr != nil {
			return nil, echErr
		}
		maxED, edHeader := dialer.ParseEarlyDataParams(q)
		stls := dialer.ParseShadowTLS(q)
		info = V2Ray{
			ID:                  legacyID,
			Add:                 legacyAdd,
			Port:                FlexibleString(legacyPort),
			Ps:                  ps,
			Host:                host,
			Path:                path,
			Net:                 obfs,
			Aid:                 FlexibleString(aid),
			TLS:                 tlsMode,
			SNI:                 sni,
			Alpn:                q.Get("alpn"),
			AllowInsecure:       FlexibleBool(dialer.ParseAllowInsecure(q)),
			MaxEarlyData:        FlexibleInt(maxED),
			EarlyDataHeaderName: edHeader,
			ECH:                 echOpts,
			Mode:                q.Get("mode"),
			Extra:               q.Get("extra"),
			Fingerprint:         q.Get("fp"),
			Stls:                stls.Version,
			StlsPass:            stls.Pass,
			StlsSni:             stls.SNI,
			StlsStrict:          FlexibleBool(stls.Strict),
		}
		if isReality {
			info.PublicKey = q.Get("pbk")
			info.ShortId = q.Get("sid")
			info.SpiderX = q.Get("spx")
		}
		if err := info.parseMuxQuery(q); err != nil {
			return nil, err
		}
		if info.Net == "websocket" {
			info.Net = "ws"
		}
	} else {
		err = json.Unmarshal([]byte(raw), &info)
		if err != nil {
			return
		}
		if info.ECH.IsEnabled() {
			if _, echErr := ech.NewState(info.ECH); echErr != nil {
				return nil, fmt.Errorf("%w: %v", dialer.InvalidParameterErr, echErr)
			}
		}
	}
	if isXHTTPNet(info.Net) && info.Extra != "" {
		if _, xErr := xhttp.ParseExtraJSON(info.Extra); xErr != nil {
			return nil, fmt.Errorf("%w: %v", dialer.InvalidParameterErr, xErr)
		}
	}
	// correct the wrong vmess as much as possible
	if strings.HasPrefix(info.Host, "/") && info.Path == "" {
		info.Path = info.Host
		info.Host = ""
	}
	if info.Net == "" || strings.EqualFold(info.Net, "none") {
		info.Net = "tcp"
	} else if strings.EqualFold(info.Net, "websocket") {
		info.Net = "ws"
	}
	if info.Aid == "" {
		info.Aid = "0"
	}
	info.Protocol = "vmess"
	return &info, nil
}

func (s *V2Ray) ExportToURL() string {
	switch s.Protocol {
	case "vless":
		// https://github.com/reality/Xray-core/issues/91
		var query = make(url.Values)
		common.SetValue(&query, "type", s.Net)
		common.SetValue(&query, "security", s.TLS)
		switch strings.ToLower(s.Net) {
		case "websocket", "ws", "http", "http2", "h2", "httpupgrade":
			common.SetValue(&query, "path", s.Path)
			common.SetValue(&query, "host", s.Host)
		case "xhttp", "splithttp":
			common.SetValue(&query, "path", s.Path)
			common.SetValue(&query, "host", s.Host)
			common.SetValue(&query, "mode", s.Mode)
			common.SetValue(&query, "extra", s.Extra)
		case "mkcp", "kcp":
			common.SetValue(&query, "headerType", s.Type)
			common.SetValue(&query, "seed", s.Path)
		case "tcp":
			common.SetValue(&query, "headerType", s.Type)
			common.SetValue(&query, "host", s.Host)
			common.SetValue(&query, "path", s.Path)
		case "grpc":
			common.SetValue(&query, "serviceName", s.Path)
			common.SetValue(&query, "host", s.Host)
		case "meek":
			common.SetValue(&query, "url", s.Path)
		}

		//TODO: QUIC
		common.SetValue(&query, "encryption", s.Encryption)
		common.SetValue(&query, "packet_encoding", s.PacketEncoding)
		if strings.EqualFold(s.Net, "ws") || strings.EqualFold(s.Net, "websocket") {
			if s.MaxEarlyData > 0 {
				common.SetValue(&query, "ed", strconv.Itoa(int(s.MaxEarlyData)))
			}
			common.SetValue(&query, "eh", s.EarlyDataHeaderName)
		}
		if s.Stls != "" {
			dialer.ExportShadowTLS(&query, dialer.ShadowTLSOptions{
				Version: s.Stls,
				Pass:    s.StlsPass,
				SNI:     s.StlsSni,
				Strict:  bool(s.StlsStrict),
			}, s.SNI)
			if s.TLS == "none" {
				common.SetValue(&query, "sni", s.SNI)
				common.SetValue(&query, "fp", s.Fingerprint)
				if s.AllowInsecure {
					common.SetValue(&query, "allowInsecure", "1")
				}
			}
		}
		if s.TLS != "none" {
			common.SetValue(&query, "sni", s.SNI)
			common.SetValue(&query, "alpn", s.Alpn)
			common.SetValue(&query, "flow", s.Flow)
			common.SetValue(&query, "fp", s.Fingerprint)
			common.SetValue(&query, "pbk", s.PublicKey)
			common.SetValue(&query, "sid", s.ShortId)
			common.SetValue(&query, "spx", s.SpiderX)
			if s.AllowInsecure {
				common.SetValue(&query, "allowInsecure", "1")
			}
			dialer.ExportECH(&query, s.ECH)
		} else if strings.EqualFold(s.Net, "grpc") {
			// gRPC always enables TLS even when security is omitted.
			common.SetValue(&query, "sni", s.SNI)
			common.SetValue(&query, "fp", s.Fingerprint)
			if s.AllowInsecure {
				common.SetValue(&query, "allowInsecure", "1")
			}
			dialer.ExportECH(&query, s.ECH)
		} else if strings.EqualFold(s.Net, "xhttp") || strings.EqualFold(s.Net, "splithttp") {
			common.SetValue(&query, "alpn", s.Alpn)
			common.SetValue(&query, "fp", s.Fingerprint)
		}
		if s.Mux && !s.Smux {
			common.SetValue(&query, "mux", "1")
			if s.MuxConcurrency > 0 {
				common.SetValue(&query, "mux_concurrency", strconv.Itoa(int(s.MuxConcurrency)))
			}
			if s.MuxIdleTimeout > 0 {
				common.SetValue(&query, "mux_idle_timeout", strconv.Itoa(int(s.MuxIdleTimeout)))
			}
		}

		if s.Smux {
			dialer.ExportSmux(&query, dialer.SmuxOptions{
				Enabled:     true,
				Protocol:    s.SmuxProtocol,
				Padding:     bool(s.SmuxPadding),
				Concurrency: int(s.MuxConcurrency),
				IdleTimeout: int(s.MuxIdleTimeout),
				MinSpare:    int(s.MuxMinSpare),
				MaxDialing:  int(s.MuxMaxDialing),
				Brutal:      bool(s.SmuxBrutal),
				BrutalUp:    s.SmuxBrutalUp,
				BrutalDown:  s.SmuxBrutalDown,
			})
		}
		U := url.URL{
			Scheme:   "vless",
			User:     url.User(s.ID),
			Host:     net.JoinHostPort(s.Add, string(s.Port)),
			RawQuery: query.Encode(),
			Fragment: s.Ps,
		}
		return U.String()
	case "vmess":
		cp := *s
		cp.V = "2"
		b, _ := json.Marshal(&cp)
		// Raw, not TrimSuffix: padding may be one OR two '=', so trimming a
		// single one left an invalid base64 body that no client could parse.
		return "vmess://" + base64.RawStdEncoding.EncodeToString(b)
	}
	//log.Warn("unexpected protocol: %v", v.Protocol)
	return ""
}

// jsonStringField extracts a string field from a JSON object, returning "" if
// the field is absent or not a string. It replaces jsoniter.Get(...).ToString().
func jsonStringField(data []byte, key string) string {
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return ""
	}
	v, _ := m[key].(string)
	return v
}

func parseVMessLegacy(s string) (id, host, port string, ok bool) {
	at := strings.LastIndexByte(s, '@')
	if at < 0 {
		return "", "", "", false
	}
	userInfo, hostPort := s[:at], s[at+1:]
	colon := strings.IndexByte(userInfo, ':')
	if colon < 0 || colon+1 >= len(userInfo) {
		return "", "", "", false
	}
	id = userInfo[colon+1:]
	portSep := strings.LastIndexByte(hostPort, ':')
	if portSep <= 0 || portSep+1 >= len(hostPort) {
		return "", "", "", false
	}
	host, port = hostPort[:portSep], hostPort[portSep+1:]
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if host == "" {
		return "", "", "", false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return "", "", "", false
		}
	}
	return id, host, port, true
}

func (s *V2Ray) effectiveSNI() string {
	if s.SNI != "" {
		return s.SNI
	}
	return s.Host
}

func (s *V2Ray) buildRealityDialer(parent netproxy.Dialer, option *dialer.ExtraOption, alpn string) (netproxy.Dialer, error) {
	sni := s.effectiveSNI()
	fp := option.EffectiveFingerprint(s.Fingerprint)
	if fp == "" {
		fp = "chrome"
	}
	return tls.NewRealityFromConfig(tls.RealityConfig{
		Host:        s.Add,
		ServerName:  sni,
		ALPN:        dialer.SplitCSV(alpn),
		ShortID:     s.ShortId,
		PublicKey:   s.PublicKey,
		SpiderX:     s.SpiderX,
		Fingerprint: fp,
	}, parent, option)
}

func isXHTTPNet(netName string) bool {
	return strings.EqualFold(netName, "xhttp") || strings.EqualFold(netName, "splithttp")
}

func (s *V2Ray) buildXHTTPDialer(parent netproxy.Dialer, option *dialer.ExtraOption, echOpts ech.Options) (netproxy.Dialer, error) {
	if s.Flow != "" {
		return nil, fmt.Errorf("xhttp is incompatible with flow: %s", s.Flow)
	}
	extra, err := xhttp.ParseExtraJSON(s.Extra)
	if err != nil {
		return nil, err
	}

	sni := s.effectiveSNI()
	primary := xhttp.EndpointConfig{
		Address:        net.JoinHostPort(s.Add, string(s.Port)),
		Host:           s.Host,
		Path:           s.Path,
		Security:       s.TLS,
		SNI:            sni,
		ALPN:           dialer.SplitCSV(s.Alpn),
		AllowInsecure:  bool(s.AllowInsecure) || option.AllowInsecure,
		Fingerprint:    s.Fingerprint,
		PublicKey:      s.PublicKey,
		ShortId:        s.ShortId,
		SpiderX:        s.SpiderX,
		ECH:            echOpts,
		TLS:            option.TLS,
		UseEndpointTLS: true,
	}

	xCfg := &xhttp.Config{
		Host: s.Host,
		Path: s.Path,
		Mode: s.Mode,
	}
	if extra != nil {
		applyXHTTPExtra(xCfg, extra)
		if extra.XMUX != nil {
			primary.KeepAlivePeriod = time.Duration(extra.XMUX.HKeepAlivePeriod) * time.Second
		}
	}

	dcfg := xhttp.DialerConfig{
		Primary: primary,
		Config:  xCfg,
	}

	if extra != nil && extra.DownloadSettings != nil {
		ds := extra.DownloadSettings
		if ds.Network != "" && !isXHTTPNet(ds.Network) {
			return nil, fmt.Errorf("xhttp: unsupported downloadSettings network %q", ds.Network)
		}
		dlHost := s.Add
		if ds.Address != "" {
			dlHost = ds.Address
		}
		dlPort := string(s.Port)
		if ds.Port > 0 {
			dlPort = strconv.Itoa(ds.Port)
		}
		endpointChanged := (ds.Address != "" && ds.Address != s.Add) ||
			(ds.Port > 0 && strconv.Itoa(ds.Port) != string(s.Port)) ||
			(ds.Security != "" && !strings.EqualFold(ds.Security, s.TLS))

		var dlEP xhttp.EndpointConfig
		if endpointChanged {
			// Do not leak primary's SNI, ECH, REALITY, AllowInsecure, pins,
			// VerifyName, or KeepAlivePeriod onto a distinct download endpoint.
			dlEP = xhttp.EndpointConfig{
				Address:        net.JoinHostPort(dlHost, dlPort),
				Security:       s.TLS,
				UseEndpointTLS: true,
				TLS: tlscert.Options{
					CA:                option.TLS.CA,
					CAPath:            option.TLS.CAPath,
					AppendSystemRoots: option.TLS.AppendSystemRoots,
				},
			}
			if ds.Security != "" {
				dlEP.Security = strings.ToLower(ds.Security)
			}
		} else {
			dlEP = primary
			dlEP.Address = net.JoinHostPort(dlHost, dlPort)
			dlEP.KeepAlivePeriod = 0
			if ds.Security != "" {
				dlEP.Security = strings.ToLower(ds.Security)
			}
		}
		if ts := ds.TLSSettings; ts != nil {
			if ts.ServerName != "" {
				dlEP.SNI = ts.ServerName
			}
			if len(ts.ALPN) > 0 {
				dlEP.ALPN = ts.ALPN
			}
			if ts.Fingerprint != "" {
				dlEP.Fingerprint = ts.Fingerprint
			}
			if ts.AllowInsecure {
				dlEP.AllowInsecure = true
			}
			if ts.ECHConfigList != "" {
				parsedECH, err := ech.ParseQueryValue(ts.ECHConfigList)
				if err != nil {
					return nil, fmt.Errorf("xhttp downloadSettings.tlsSettings.echConfigList: %w", err)
				}
				dlEP.ECH = dialer.ResolveECH(parsedECH, option)
			}
		}
		if rs := ds.RealitySettings; rs != nil {
			if rs.ServerName != "" {
				dlEP.SNI = rs.ServerName
			}
			if rs.Fingerprint != "" {
				dlEP.Fingerprint = rs.Fingerprint
			}
			if rs.PublicKey != "" {
				dlEP.PublicKey = rs.PublicKey
			}
			if rs.ShortId != "" {
				dlEP.ShortId = rs.ShortId
			}
			if rs.SpiderX != "" {
				dlEP.SpiderX = rs.SpiderX
			}
		}

		dlCfg := *xCfg
		dlCfg.DownloadConfig = nil
		dlCfg.ReuseConfig = nil
		dlCfg.DefaultHeaders = nil
		dlCfg.Scheme = ""
		if endpointChanged {
			dlCfg.Host = ""
		}
		if xs := ds.XHTTPSettings; xs != nil {
			if xs.Host != "" {
				dlCfg.Host = xs.Host
				dlEP.Host = xs.Host
			}
			if xs.Path != "" {
				dlCfg.Path = xs.Path
				dlEP.Path = xs.Path
			}
			if len(xs.Headers) > 0 {
				dlCfg.Headers = xs.Headers
			}
			if xs.NoGRPCHeader != nil {
				dlCfg.NoGRPCHeader = *xs.NoGRPCHeader
			}
			if xs.XPaddingBytes != "" {
				dlCfg.XPaddingBytes = string(xs.XPaddingBytes)
			}
			if xs.Extra != nil {
				applyXHTTPExtra(&dlCfg, xs.Extra)
				if xs.Extra.XMUX != nil {
					dlEP.KeepAlivePeriod = time.Duration(xs.Extra.XMUX.HKeepAlivePeriod) * time.Second
				}
			}
			if dlCfg.ReuseConfig == nil && xs.XMUX != nil {
				dlCfg.ReuseConfig = xs.XMUX.ToReuseConfig()
				dlEP.KeepAlivePeriod = time.Duration(xs.XMUX.HKeepAlivePeriod) * time.Second
			}
		}
		if dlCfg.Host == "" {
			if dlEP.SNI != "" {
				dlCfg.Host = dlEP.SNI
			} else {
				dlCfg.Host = dlHost
			}
			if !strings.HasPrefix(dlCfg.Host, "[") && strings.Contains(dlCfg.Host, ":") {
				dlCfg.Host = "[" + dlCfg.Host + "]"
			}
		}
		xCfg.DownloadConfig = &dlCfg
		dcfg.Download = &dlEP
	}

	return xhttp.NewDialer(parent, dcfg, option)
}

func applyXHTTPExtra(cfg *xhttp.Config, extra *xhttp.ExtraConfig) {
	if len(extra.Headers) > 0 {
		cfg.Headers = extra.Headers
	}
	if extra.NoGRPCHeader {
		cfg.NoGRPCHeader = true
	}
	if extra.XPaddingBytes != "" {
		cfg.XPaddingBytes = string(extra.XPaddingBytes)
	}
	if extra.XPaddingObfsMode {
		cfg.XPaddingObfsMode = true
	}
	if extra.XPaddingKey != "" {
		cfg.XPaddingKey = extra.XPaddingKey
	}
	if extra.XPaddingHeader != "" {
		cfg.XPaddingHeader = extra.XPaddingHeader
	}
	if extra.XPaddingPlacement != "" {
		cfg.XPaddingPlacement = extra.XPaddingPlacement
	}
	if extra.XPaddingMethod != "" {
		cfg.XPaddingMethod = extra.XPaddingMethod
	}
	if extra.UplinkHTTPMethod != "" {
		cfg.UplinkHTTPMethod = extra.UplinkHTTPMethod
	}
	if extra.SessionIDPlacement != "" {
		cfg.SessionPlacement = extra.SessionIDPlacement
	} else if extra.SessionPlacement != "" {
		cfg.SessionPlacement = extra.SessionPlacement
	}
	if extra.SessionIDKey != "" {
		cfg.SessionKey = extra.SessionIDKey
	} else if extra.SessionKey != "" {
		cfg.SessionKey = extra.SessionKey
	}
	if extra.SessionIDTable != "" {
		cfg.SessionTable = extra.SessionIDTable
	}
	if extra.SessionIDLength != "" {
		cfg.SessionLength = string(extra.SessionIDLength)
	}
	if extra.SeqPlacement != "" {
		cfg.SeqPlacement = extra.SeqPlacement
	}
	if extra.SeqKey != "" {
		cfg.SeqKey = extra.SeqKey
	}
	if extra.UplinkDataPlacement != "" {
		cfg.UplinkDataPlacement = extra.UplinkDataPlacement
	}
	if extra.UplinkDataKey != "" {
		cfg.UplinkDataKey = extra.UplinkDataKey
	}
	if extra.UplinkChunkSize != "" {
		cfg.UplinkChunkSize = string(extra.UplinkChunkSize)
	}
	if extra.ScMaxEachPostBytes != "" {
		cfg.ScMaxEachPostBytes = string(extra.ScMaxEachPostBytes)
	}
	if extra.ScMinPostsIntervalMs != "" {
		cfg.ScMinPostsIntervalMs = string(extra.ScMinPostsIntervalMs)
	}
	if extra.XMUX != nil {
		cfg.ReuseConfig = extra.XMUX.ToReuseConfig()
	}
}
