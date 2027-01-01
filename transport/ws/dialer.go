package ws

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/common/tlscert"
	"github.com/daeuniverse/outbound/common/ua"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	transportTls "github.com/daeuniverse/outbound/transport/tls"
	utls "github.com/refraction-networking/utls"
)

func init() {
	dialer.FromLinkRegister("ws", NewWs)
	dialer.FromLinkRegister("wss", NewWs)
}

// Ws is a base Ws struct
type Ws struct {
	protocol.StatelessDialer
	wsAddr          string
	dialAddr        string
	wsHost          string
	reqURI          string
	header          http.Header
	tlsClientConfig *tls.Config
	passthroughUdp  bool
	fragment        transportTls.FragmentConfig

	wssScheme bool
	// utls fingerprint impersonation for the wss TLS layer. Go stdlib TLS
	// fingerprints are singled out by CDN-fronted endpoints (CF JA3 scoring);
	// when utlsEnabled the wss dial impersonates the chosen browser.
	utlsEnabled bool
	utlsID      utls.ClientHelloID
	utlsConfig  *utls.Config
	// alpn forced to http/1.1 unless the link overrides it: browser
	// fingerprints advertise h2, and a server picking h2 breaks HTTP/1.1
	// WebSocket Upgrade.
	alpn                []string
	maxEarlyData        int
	earlyDataHeaderName string
	ech                 *ech.State
	echServerName       string
}

type wsConnSlotKey struct{}

type wsConnSlot struct {
	mu      sync.Mutex
	c       net.Conn
	aborted bool
}

func (s *wsConnSlot) set(c net.Conn) {
	if s == nil || c == nil {
		return
	}
	s.mu.Lock()
	s.c = c
	aborted := s.aborted
	s.mu.Unlock()
	if aborted {
		_ = c.SetDeadline(time.Unix(1, 0))
		_ = c.Close()
	}
}

func (s *wsConnSlot) abort() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.aborted = true
	c := s.c
	s.mu.Unlock()
	if c != nil {
		_ = c.SetDeadline(time.Unix(1, 0))
		_ = c.Close()
	}
}

type WsConfig struct {
	Scheme              string
	Host                string
	Path                string
	Hostname            string // Hostname in Http Header
	Alpn                string
	Sni                 string
	AllowInsecure       bool
	PassthroughUdp      bool
	MaxEarlyData        int
	EarlyDataHeaderName string
	ECH                 ech.Options
}

// NewWs returns a Ws infra.
func NewWs(link string) (dialer.Dialer, *dialer.Property, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, nil, fmt.Errorf("NewWs: %w", err)
	}

	query := u.Query()

	t := &WsConfig{
		Scheme:   u.Scheme,
		Host:     u.Host,
		Hostname: query.Get("host"),
		Path:     u.Path,
		Alpn:     query.Get("alpn"),
		Sni:      query.Get("sni"),
	}
	// The V2Ray share format carries the ws path as the "path" query param
	// (e.g. ...&type=ws&path=%2Fcustom), not as the URL path. Without this
	// fallback the dial goes to "/" and CDN-fronted nodes fail the upgrade
	// (301/403) with a bare "websocket: bad handshake".
	if t.Path == "" {
		t.Path = query.Get("path")
	}
	if t.Path != "" && !strings.HasPrefix(t.Path, "/") {
		t.Path = "/" + t.Path
	}

	if t.Hostname == "" {
		t.Hostname = u.Hostname()
	}
	t.PassthroughUdp, _ = strconv.ParseBool(query.Get("passthroughUdp"))
	t.MaxEarlyData, t.EarlyDataHeaderName = dialer.ParseEarlyDataParams(query)

	if u.Scheme == "wss" {
		t.AllowInsecure = dialer.ParseAllowInsecure(query)
		echOpts, err := dialer.ParseECH(query)
		if err != nil {
			return nil, nil, fmt.Errorf("NewWs: %w", err)
		}
		t.ECH = echOpts
	}

	return t, &dialer.Property{
		Name:     u.Fragment,
		Address:  t.Host,
		Protocol: u.Scheme,
		Link:     link,
	}, nil
}

func (s *WsConfig) Dialer(option *dialer.ExtraOption, nextDialer netproxy.Dialer) (netproxy.Dialer, error) {
	if option == nil {
		option = &dialer.ExtraOption{}
	}
	wsPath, wsQuery, hasQuery := strings.Cut(s.Path, "?")
	if wsPath != "" && !strings.HasPrefix(wsPath, "/") {
		wsPath = "/" + wsPath
	}
	maxED := s.MaxEarlyData
	edHeader := s.EarlyDataHeaderName
	if hasQuery {
		if q, qerr := url.ParseQuery(wsQuery); qerr == nil &&
			(q.Has("ed") || q.Has("eh") || q.Has("early-data-header-name") || q.Has("early_data_header_name")) {
			qMaxED, qHeader := dialer.ParseEarlyDataParams(q)
			if maxED <= 0 && qMaxED > 0 {
				maxED = qMaxED
			}
			if edHeader == "" && qHeader != "" {
				edHeader = qHeader
			}
			q.Del("ed")
			q.Del("eh")
			q.Del("early-data-header-name")
			q.Del("early_data_header_name")
			wsQuery = q.Encode()
		}
	}
	if maxED > 0 && edHeader == "" {
		edHeader = "Sec-WebSocket-Protocol"
	}
	wsUrl := url.URL{
		Scheme:   s.Scheme,
		Host:     s.Host,
		Path:     wsPath,
		RawQuery: wsQuery,
	}
	ws := &Ws{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: nextDialer,
		},
		wssScheme:           s.Scheme == "wss",
		wsAddr:              wsUrl.String(),
		dialAddr:            wsDialAddr(&wsUrl),
		wsHost:              wsUrl.Host,
		reqURI:              wsUrl.RequestURI(),
		passthroughUdp:      s.PassthroughUdp,
		maxEarlyData:        maxED,
		earlyDataHeaderName: edHeader,
		header:              http.Header{},
		tlsClientConfig: &tls.Config{
			ServerName:         s.Sni,
			InsecureSkipVerify: s.AllowInsecure || option.AllowInsecure,
		},
	}
	ws.header.Set("Host", s.Hostname)
	// Keep the WebSocket handshake consistent with the impersonated TLS
	// fingerprint: a Chrome ClientHello paired with the Go default UA is
	// linkable across layers. Respect explicit tls_implementation="tls" so
	// callers opting into stdlib TLS are not silently switched to uTLS.
	if option.TlsImplementation != "tls" && option.UtlsImitate != "" {
		id, err := transportTls.NameToUtlsClientHelloID(option.UtlsImitate)
		if err != nil {
			return nil, err
		}
		if id != nil {
			ua.ApplyTo(ws.header, id)
			ws.utlsEnabled = true
			ws.utlsID = *id
		} else {
			ua.ApplyTo(ws.header, nil)
		}
	} else {
		ua.ApplyTo(ws.header, nil)
	}
	// Force HTTP/1.1-compatible ALPN: RFC 6455 WebSocket only speaks HTTP/1.1
	// Upgrade, so advertising h2/h3 lets H2-preferring servers negotiate HTTP/2
	// and fail every handshake.
	ws.alpn = []string{"http/1.1"}
	if len(s.Alpn) > 0 {
		var filtered []string
		for _, tok := range strings.Split(s.Alpn, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" || strings.EqualFold(tok, "h2") || strings.EqualFold(tok, "h3") {
				continue
			}
			filtered = append(filtered, tok)
		}
		if len(filtered) > 0 {
			ws.alpn = filtered
		}
	}
	ws.tlsClientConfig.NextProtos = ws.alpn
	origSkip := ws.tlsClientConfig.InsecureSkipVerify
	origRoots := ws.tlsClientConfig.RootCAs
	var compiledTLS *tlscert.Compiled
	if ws.wssScheme && !option.TLS.IsEmpty() {
		var cerr error
		compiledTLS, cerr = tlscert.Compile(option.TLS)
		if cerr != nil {
			return nil, cerr
		}
		compiledTLS.ApplyToStdTLS(ws.tlsClientConfig)
	}
	if ws.utlsEnabled {
		ws.utlsConfig = &utls.Config{
			ServerName:         ws.tlsClientConfig.ServerName,
			NextProtos:         ws.alpn,
			InsecureSkipVerify: origSkip,
			RootCAs:            origRoots,
		}
		compiledTLS.ApplyToUTLS(ws.utlsConfig)
	}
	var err error
	if ws.fragment, err = transportTls.ParseFragmentConfig(ws.wssScheme, option); err != nil {
		return nil, err
	}
	if ws.wssScheme {
		if ws.ech, err = ech.NewState(dialer.ResolveECH(s.ECH, option)); err != nil {
			return nil, err
		}
		ws.echServerName = s.Sni
		if ws.echServerName == "" {
			ws.echServerName = wsUrl.Hostname()
		}
	}
	return ws, nil
}

func (s *Ws) tlsServerName(addr string) string {
	if s.tlsClientConfig.ServerName != "" {
		return s.tlsClientConfig.ServerName
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

func (s *Ws) dialTLSConn(ctx context.Context, addr string, echList []byte) (net.Conn, error) {
	c, err := s.rawDial(ctx, addr)
	if err != nil {
		return nil, err
	}
	serverName := s.tlsServerName(addr)
	if s.utlsEnabled {
		tlsCfg := s.utlsConfig
		if len(echList) > 0 || serverName != tlsCfg.ServerName {
			tlsCfg = tlsCfg.Clone()
			tlsCfg.ServerName = serverName
			if len(echList) > 0 {
				ech.ApplyUTLS(tlsCfg, echList)
			}
		}
		uConn, err := transportTls.NewUClient(c, tlsCfg, s.utlsID)
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		if err := uConn.HandshakeContext(ctx); err != nil {
			_ = uConn.Close()
			return nil, err
		}
		return uConn, nil
	}
	tlsCfg := s.tlsClientConfig
	if len(echList) > 0 || serverName != tlsCfg.ServerName {
		tlsCfg = tlsCfg.Clone()
		tlsCfg.ServerName = serverName
		if len(echList) > 0 {
			ech.ApplyStdTLS(tlsCfg, echList)
		}
	}
	tConn := tls.Client(c, tlsCfg)
	if err := tConn.HandshakeContext(ctx); err != nil {
		_ = tConn.Close()
		return nil, err
	}
	return tConn, nil
}

func (s *Ws) dialWithAbort(ctx context.Context, hdr http.Header, echList []byte) (*conn, error) {
	attemptCtx := ctx
	var stop func() bool
	if ctx.Done() != nil {
		slot := &wsConnSlot{}
		attemptCtx = context.WithValue(ctx, wsConnSlotKey{}, slot)
		stop = context.AfterFunc(ctx, slot.abort)
	}
	var raw net.Conn
	var err error
	if s.wssScheme {
		raw, err = s.dialTLSConn(attemptCtx, s.dialAddr, echList)
	} else {
		raw, err = s.rawDial(attemptCtx, s.dialAddr)
	}
	if err != nil {
		if stop != nil && !stop() {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
		}
		return nil, err
	}
	wc, err := handshake(attemptCtx, raw, s.reqURI, s.wsHost, hdr)
	if err != nil {
		_ = raw.Close()
		if stop != nil && !stop() {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
		}
		return nil, err
	}
	if stop != nil && !stop() {
		_ = wc.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
	}
	return wc, nil
}

func (s *Ws) dialWS(ctx context.Context, hdr http.Header) (*conn, error) {
	if s.ech == nil {
		return s.dialWithAbort(ctx, hdr, nil)
	}
	return ech.DialRetry(ctx, s.ech, s.echServerName, func(retryCtx context.Context, echList []byte) (*conn, error) {
		return s.dialWithAbort(retryCtx, hdr, echList)
	})
}

func (s *Ws) rawDial(ctx context.Context, addr string) (net.Conn, error) {
	c, err := s.ParentDialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c = s.fragment.Wrap(c)
	if slot, ok := ctx.Value(wsConnSlotKey{}).(*wsConnSlot); ok {
		slot.set(c)
	}
	return c, nil
}

func (s *Ws) DialContext(ctx context.Context, network, addr string) (c net.Conn, err error) {
	switch network {
	case "tcp":
		if s.maxEarlyData > 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			var timeout time.Duration
			if dl, ok := ctx.Deadline(); ok {
				timeout = time.Until(dl)
				if timeout <= 0 {
					return nil, context.DeadlineExceeded
				}
			}
			return newEarlyDataConn(s, timeout), nil
		}
		wc, err := s.dialWS(ctx, s.header)
		if err != nil {
			return nil, fmt.Errorf("[Ws]: dial to %s: %w", s.wsAddr, err)
		}
		return wc, nil
	case "udp":
		if s.passthroughUdp {
			return s.ParentDialer.DialContext(ctx, network, addr)
		}
		return nil, fmt.Errorf("%w: ws+udp", netproxy.UnsupportedTunnelTypeError)
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func (s *Ws) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	if s.passthroughUdp {
		return s.ParentDialer.ListenPacket(ctx, addr)
	}
	return nil, fmt.Errorf("%w: ws+udp", netproxy.UnsupportedTunnelTypeError)
}
