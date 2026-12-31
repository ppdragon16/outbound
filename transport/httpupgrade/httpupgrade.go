package httpupgrade

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/common/ua"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	transportTls "github.com/daeuniverse/outbound/transport/tls"
)

var (
	httpUpgradeReadReq    = &http.Request{Method: http.MethodGet}
	httpUpgradeReaderPool = sync.Pool{
		New: func() any { return bufio.NewReaderSize(nil, 4<<10) },
	}
)

type Dialer struct {
	protocol.StatelessDialer
	host string
	path string
	// headers keeps the upgrade handshake's cleartext headers in sync with the
	// impersonated TLS fingerprint. nil means "no fingerprint context" and
	// falls back to the default browser headers at request time.
	headers http.Header

	reqMu    sync.Mutex
	reqBytes []byte
}

func (t *Dialer) buildUpgradeReqLocked() ([]byte, error) {
	req, err := http.NewRequest("GET", t.path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Connection", "upgrade")
	req.Header.Set("Upgrade", "websocket")
	headers := t.headers
	if headers == nil {
		headers = ua.Headers(nil)
	}
	for k, v := range headers {
		req.Header[k] = v
	}
	req.Host = t.host
	var buf bytes.Buffer
	if err := req.Write(&buf); err != nil {
		return nil, err
	}
	t.reqBytes = buf.Bytes()
	return t.reqBytes, nil
}

func (t *Dialer) upgradeRequestBytes() ([]byte, error) {
	t.reqMu.Lock()
	defer t.reqMu.Unlock()
	if t.reqBytes != nil {
		return t.reqBytes, nil
	}
	return t.buildUpgradeReqLocked()
}

// UseFingerprintName makes the upgrade handshake carry the headers a real
// browser with the same fingerprint would send ("chrome_auto", "firefox_120",
// ...). Unknown names fall back to default browser headers.
func (t *Dialer) UseFingerprintName(name string) *Dialer {
	t.reqMu.Lock()
	t.headers = transportTls.FingerprintHeaders(name)
	_, _ = t.buildUpgradeReqLocked()
	t.reqMu.Unlock()
	return t
}

func NewDialer(s string, d netproxy.Dialer) (*Dialer, error) {
	return NewDialerWithOption(s, d, nil)
}

// Config carries structured parameters for NewFromConfig without URL encoding.
type Config struct {
	Host          string
	Path          string
	HTTPS         bool
	ServerName    string
	AllowInsecure bool
	ECH           ech.Options
}

// NewFromConfig constructs an HTTPUpgrade dialer directly from structured config.
func NewFromConfig(cfg Config, d netproxy.Dialer, option *dialer.ExtraOption) (*Dialer, error) {
	path := cfg.Path
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	t := &Dialer{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: d,
		},
		host: cfg.Host,
		path: path,
	}
	if cfg.HTTPS {
		tlsCfg := &transportTls.TLSConfig{
			// Host left empty so DialContext forwards addr to ParentDialer.
			Sni:           cfg.ServerName,
			Alpn:          "http/1.1",
			AllowInsecure: cfg.AllowInsecure,
			ECH:           cfg.ECH,
		}
		tlsDialer, err := tlsCfg.Dialer(option, d)
		if err != nil {
			return nil, fmt.Errorf("NewHTTPUpgrade: %w", err)
		}
		t.ParentDialer = tlsDialer
	}
	return t, nil
}

func NewDialerWithOption(s string, d netproxy.Dialer, option *dialer.ExtraOption) (*Dialer, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("NewHTTPUpgrade: %w", err)
	}
	query := u.Query()
	host := query.Get("host")
	if host == "" {
		host = u.Hostname()
	}
	cfg := Config{
		Host:          host,
		Path:          query.Get("path"),
		HTTPS:         u.Scheme == "https",
		AllowInsecure: dialer.ParseAllowInsecure(query),
	}
	if cfg.HTTPS {
		cfg.ServerName = query.Get("serverName")
		if cfg.ServerName == "" {
			cfg.ServerName = u.Hostname()
		}
		cfg.ECH, err = dialer.ParseECH(query)
		if err != nil {
			return nil, fmt.Errorf("NewHTTPUpgrade: %w", err)
		}
	}
	return NewFromConfig(cfg, d, option)
}

func (t *Dialer) DialContext(ctx context.Context, network, addr string) (c net.Conn, err error) {
	switch network {
	case "tcp":
		conn, err := t.ParentDialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}

		reqBytes, err := t.upgradeRequestBytes()
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("httpupgrade: %w", err)
		}

		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		}
		var stopCancel func() bool
		if ctx.Done() != nil {
			stopCancel = context.AfterFunc(ctx, func() {
				_ = conn.SetDeadline(time.Now())
			})
		}

		_, err = iout.WriteFull(conn, reqBytes)
		if err != nil {
			if stopCancel != nil {
				stopCancel()
			}
			_ = conn.Close()
			return nil, fmt.Errorf("httpupgrade: %w", err)
		}

		// http.ReadResponse reads through this reader, and the reader fills its
		// whole 4 KiB window per read: a server that speaks first, or plain
		// TCP coalescing, leaves payload buffered here while the raw conn is
		// already drained. Returning the raw conn would drop those bytes and
		// desynchronize the upgraded session, so the reader stays in the read
		// path. (This is what the removed TODO called unreliable.)
		br := httpUpgradeReaderPool.Get().(*bufio.Reader)
		br.Reset(conn)
		resp, err := http.ReadResponse(br, httpUpgradeReadReq)
		if stopCancel != nil {
			if !stopCancel() && err == nil {
				_ = conn.Close()
				_ = resp.Body.Close()
				br.Reset(nil)
				httpUpgradeReaderPool.Put(br)
				return nil, fmt.Errorf("httpupgrade: %w", ctx.Err())
			}
		}
		if err != nil {
			br.Reset(nil)
			httpUpgradeReaderPool.Put(br)
			_ = conn.Close()
			return nil, fmt.Errorf("httpupgrade: %w", err)
		}
		_ = conn.SetDeadline(time.Time{})

		if resp.StatusCode == http.StatusSwitchingProtocols &&
			strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") &&
			headerContainsToken(resp.Header.Values("Connection"), "upgrade") {
			if br.Buffered() > 0 {
				return netproxy.NewBufferedConn(conn, br), nil
			}
			br.Reset(nil)
			httpUpgradeReaderPool.Put(br)
			return conn, nil
		}
		_ = conn.Close()
		_ = resp.Body.Close()
		br.Reset(nil)
		httpUpgradeReaderPool.Put(br)
		return nil, errors.New("httpupgrade: unrecognized reply")

	case "udp":
		return nil, fmt.Errorf("%w: httpupgrade+udp", netproxy.UnsupportedTunnelTypeError)
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func headerContainsToken(values []string, token string) bool {
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func (d *Dialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	return nil, fmt.Errorf("%w: httpupgrade+udp", netproxy.UnsupportedTunnelTypeError)
}
