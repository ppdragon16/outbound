package httpupgrade

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/daeuniverse/outbound/common/ua"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	transportTls "github.com/daeuniverse/outbound/transport/tls"
)

type Dialer struct {
	protocol.StatelessDialer
	tlsConfig  *utls.Config
	addr       string
	host       string
	path       string
	serverName string
	skipVerify bool
	// headers keeps the upgrade handshake's cleartext headers in sync with the
	// impersonated TLS fingerprint. nil means "no fingerprint context" and
	// falls back to the default browser headers at request time.
	headers http.Header
}

// UseFingerprintName makes the upgrade handshake carry the headers a real
// browser with the same fingerprint would send ("chrome_auto", "firefox_120",
// ...). Unknown names fall back to default browser headers.
func (t *Dialer) UseFingerprintName(name string) *Dialer {
	t.headers = transportTls.FingerprintHeaders(name)
	return t
}

func NewDialer(s string, d netproxy.Dialer) (*Dialer, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("NewHTTPUpgrade: %w", err)
	}
	query := u.Query()

	path := query.Get("path")
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	t := &Dialer{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: d,
		},
		addr: u.Host,
		path: path,
	}

	if query.Get("allowInsecure") == "true" || query.Get("allowInsecure") == "1" ||
		query.Get("skipVerify") == "true" || query.Get("skipVerify") == "1" {
		t.skipVerify = true
	}

	t.host = query.Get("host")
	if t.host == "" {
		t.host = u.Hostname()
	}

	if u.Scheme == "https" {
		t.serverName = query.Get("serverName")
		if t.serverName == "" {
			t.serverName = u.Hostname()
		}
		t.tlsConfig = &utls.Config{
			ServerName:         t.serverName,
			InsecureSkipVerify: t.skipVerify,
			NextProtos:         []string{"http/1.1"},
		}
	}

	return t, nil
}

func (t *Dialer) DialContext(ctx context.Context, network, addr string) (c net.Conn, err error) {
	switch network {
	case "tcp":
		conn, err := t.ParentDialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}

		if t.tlsConfig != nil {
			// The uTLS conn wraps the underlay directly: one underlying write
			// per TLS record is the browser-shaped pacing this transport's
			// camouflage depends on. A record coalescer folded bursts into
			// giant writes no browser produces, and production filters
			// blackholed exactly those large-response flows.
			// (Revert of koutbound e3596a5, matching koutbound 131419a.)
			tlsConn := utls.Client(conn, t.tlsConfig)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = tlsConn.Close()
				return nil, fmt.Errorf("httpupgrade: %w", err)
			}
			conn = tlsConn
		}

		req, err := http.NewRequestWithContext(ctx, "GET", t.path, nil)
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("httpupgrade: %w", err)
		}
		req.Header.Set("Connection", "upgrade")
		req.Header.Set("Upgrade", "websocket")
		// Keep the cleartext handshake consistent with the TLS fingerprint;
		// when no fingerprint context exists, fall back to default browser
		// headers rather than leaving the Go default UA in place.
		headers := t.headers
		if headers == nil {
			headers = ua.Headers(nil)
		}
		for k, v := range headers {
			req.Header[k] = v
		}
		req.Host = t.host

		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		}
		var stopCancel func() bool
		if ctx.Done() != nil {
			stopCancel = context.AfterFunc(ctx, func() {
				_ = conn.SetDeadline(time.Now())
			})
		}

		err = req.Write(conn)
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
		br := bufio.NewReaderSize(conn, 4<<10)
		resp, err := http.ReadResponse(br, req)
		if stopCancel != nil {
			if !stopCancel() && err == nil {
				_ = resp.Body.Close()
				_ = conn.Close()
				return nil, fmt.Errorf("httpupgrade: %w", ctx.Err())
			}
		}
		if err != nil {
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
			return conn, nil
		}
		_ = resp.Body.Close()
		_ = conn.Close()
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
