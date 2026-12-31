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

	"github.com/daeuniverse/outbound/common/ua"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	transportTls "github.com/daeuniverse/outbound/transport/tls"
	"github.com/gorilla/websocket"
	utls "github.com/refraction-networking/utls"
)

var wsWriteBufferPool = &sync.Pool{}

func init() {
	dialer.FromLinkRegister("ws", NewWs)
	dialer.FromLinkRegister("wss", NewWs)
}

// Ws is a base Ws struct
type Ws struct {
	protocol.StatelessDialer
	wsAddr          string
	header          http.Header
	tlsClientConfig *tls.Config
	passthroughUdp  bool
	fragment        transportTls.FragmentConfig

	wssScheme bool
	// utls fingerprint impersonation for the wss TLS layer. gorilla's own
	// TLS is Go-stdlib-fingerprinted, which CDN-fronted endpoints (CF JA3
	// scoring) single out; when utlsEnabled the wss dial is taken over via
	// NetDialTLSContext and impersonates the chosen browser.
	utlsEnabled bool
	utlsID      utls.ClientHelloID
	// alpn forced to http/1.1 unless the link overrides it: browser
	// fingerprints advertise h2, and a server picking h2 breaks gorilla's
	// HTTP/1.1 upgrade.
	alpn                []string
	maxEarlyData        int
	earlyDataHeaderName string
	wsDialer            *websocket.Dialer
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
	if option.TlsImplementation != "tls" {
		if id, err := transportTls.NameToUtlsClientHelloID(option.UtlsImitate); err == nil && id != nil {
			ua.ApplyTo(ws.header, id)
			ws.utlsEnabled = true
			ws.utlsID = *id
		} else {
			ua.ApplyTo(ws.header, nil)
		}
	} else {
		ua.ApplyTo(ws.header, nil)
	}
	// Force HTTP/1.1-compatible ALPN: gorilla/websocket only speaks HTTP/1.1
	// Upgrade, so advertising h2/h3 lets H2-preferring servers negotiate HTTP/2
	// and fail every handshake with "malformed HTTP response".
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
	var err error
	if ws.fragment, err = transportTls.ParseFragmentConfig(ws.wssScheme, option); err != nil {
		return nil, err
	}
	ws.wsDialer = &websocket.Dialer{
		NetDialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return ws.rawDial(ctx, addr)
		},
		TLSClientConfig: ws.tlsClientConfig,
		WriteBufferSize: 32 << 10,
		WriteBufferPool: wsWriteBufferPool,
	}
	// Take the wss TLS layer over with utls when a known fingerprint is
	// configured: NetDialTLSContext replaces gorilla's stdlib-TLS dial
	// entirely (SNI/verify config is carried over below). Without this,
	// the outer TLS is Go-stdlib-fingerprinted no matter what fp= says.
	if ws.wssScheme && ws.utlsEnabled {
		ws.wsDialer.NetDialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := ws.rawDial(ctx, addr)
			if err != nil {
				return nil, err
			}
			serverName := ws.tlsClientConfig.ServerName
			if serverName == "" {
				if host, _, serr := net.SplitHostPort(addr); serr == nil {
					serverName = host
				}
			}
			tlsCfg := &utls.Config{
				ServerName:         serverName,
				NextProtos:         ws.alpn,
				InsecureSkipVerify: ws.tlsClientConfig.InsecureSkipVerify,
				RootCAs:            ws.tlsClientConfig.RootCAs,
			}
			uConn, err := transportTls.NewUClient(c, tlsCfg, ws.utlsID)
			if err != nil {
				return nil, err
			}
			if err := uConn.HandshakeContext(ctx); err != nil {
				uConn.Close()
				return nil, err
			}
			return uConn, nil
		}
	}
	return ws, nil
}

func (s *Ws) rawDial(ctx context.Context, addr string) (net.Conn, error) {
	c, err := s.ParentDialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return s.fragment.Wrap(c), nil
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
		rc, _, err := s.wsDialer.DialContext(ctx, s.wsAddr, s.header)
		if err != nil {
			return nil, fmt.Errorf("[Ws]: dial to %s: %w", s.wsAddr, err)
		}
		return newConn(rc), err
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
