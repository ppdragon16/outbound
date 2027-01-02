// Package masque implements a MASQUE proxy client (RFC 9298 CONNECT-UDP and
// plain HTTP/3 CONNECT for TCP), riding on the utls-enabled quic-go fork so
// the whole tunnel presents an HTTP/3 + QUIC datagram traffic shape.
//
// TCP: a plain CONNECT request per target, stream body carries raw bytes.
// UDP: one extended CONNECT-UDP stream per target (context id 0), UDP
// payloads travel as RFC 9297 HTTP datagrams on the stream.
package masque

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/http3"
	utls "github.com/refraction-networking/utls"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/common/quicwin"
	"github.com/daeuniverse/outbound/common/tlscert"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/protocol/tuic/congestion"
)

const (
	connectUDPProtocol = "connect-udp"
	udpPathPrefix      = "/.well-known/masque/udp/"

	// The inner connection's post-handshake datagrams (e.g. browser h3) run up
	// to ~1400 bytes; the tunnel carries up to ~1424 of them in a 1452-byte
	// outer packet (1452 minus QUIC, DATAGRAM-frame and datagram-context
	// headers). Larger datagrams cannot be relayed in one outer datagram; the
	// inner connection's path MTU discovery converges below this cap after
	// seeing the loss.
	maxDatagramSize    = 1400
	maxUDPFlows        = 128
	idleTimeout        = 5 * time.Minute
	quicPacketOverhead = 51
	streamLimitProbeTO = 250 * time.Millisecond
)

type tryRequestStreamOpener interface {
	TryOpenRequestStream() (http3.RequestStream, error)
}

type noDatagramStreamOpener interface {
	OpenRequestStreamNoDatagrams(context.Context) (http3.RequestStream, error)
	TryOpenRequestStreamNoDatagrams() (http3.RequestStream, error)
}

type connectRequestSender interface {
	SendConnectRequest(authority string, header http.Header) error
}

type connectStatusReader interface {
	ReadConnectStatus() (statusCode int, status string, err error)
}

type dialOffer struct {
	done           chan struct{}
	err            error
	leaderCanceled bool
}

type h3ConnSlot struct {
	h3conn        *http3.ClientConn
	qconn         quic.Connection
	closeUnderlay func()
	rotateAt      time.Time

	refs     atomic.Int64 // mutated under Client.mu; read atomically by activeRefs
	draining bool         // guarded by Client.mu
	closed   bool         // guarded by Client.mu
}

func (s *h3ConnSlot) isDead() bool {
	return s.qconn != nil && s.qconn.Context().Err() != nil
}

func (s *h3ConnSlot) shouldRotate(now time.Time) bool {
	return !s.rotateAt.IsZero() && !now.Before(s.rotateAt)
}

func (s *h3ConnSlot) activeRefs() int64 {
	return s.refs.Load()
}

func (s *h3ConnSlot) closeNow() {
	if s == nil {
		return
	}
	if s.h3conn != nil {
		_ = s.h3conn.CloseWithError(0, "client closed")
	}
	if s.closeUnderlay != nil {
		s.closeUnderlay()
	}
}

func isStreamLimitErr(err error) bool {
	if err == nil {
		return false
	}
	var ptrErr *quic.StreamLimitReachedError
	var valErr quic.StreamLimitReachedError
	if errors.As(err, &ptrErr) || errors.As(err, &valErr) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "no more streams") || strings.Contains(msg, "too many open streams")
}

// Client multiplexes TCP CONNECT streams and UDP CONNECT-UDP flows over a
// single HTTP/3 connection to a MASQUE proxy.
type Client struct {
	addr string // proxy "host:port"

	// authority is the value of the :authority pseudo header
	// (defaults to the proxy address).
	authority string

	// proxyAuth is the pre-encoded "Basic <base64>" Proxy-Authorization header
	// value, empty when authentication is disabled. connectHeader and
	// connectUDPHeader are pre-built immutable headers reused across requests.
	proxyAuth        string
	authErr          error
	connectHeader    http.Header
	connectUDPHeader http.Header

	tlsConf     *utls.Config
	quicConf    *quic.Config
	tlsOpts     tlscert.Options
	compiledTLS *tlscert.Compiled
	echOpts     ech.Options
	ech         *ech.State

	// dialUDP provides the underlying UDP packet conn for QUIC. When nil,
	// a local UDP socket is created.
	dialUDP func(ctx context.Context, addr string) (net.PacketConn, error)
	// resolveUDP overrides DNS resolution for addr when non-nil.
	resolveUDP func(ctx context.Context, addr string) (*net.UDPAddr, error)

	// preferV2 offers QUIC v2 (RFC 9369) in the first packet, keeping v1 for
	// version-negotiation fallback.
	preferV2 bool

	// zeroRTT sends the CONNECT / CONNECT-UDP request as QUIC 0-RTT early
	// data on a resumed session. It is cleared for good when the proxy
	// refuses the early data (see abandonEarlyData).
	zeroRTT bool

	// strictConnect makes DialContext wait for the CONNECT response, so a
	// rejected target is reported as a dial error. See WithStrictConnect.
	strictConnect bool

	// congestionControl selects the QUIC congestion controller: "bbrv3"
	// (default) or "bbr" (BBRv1). "brutal" combined with a non-zero
	// bandwidth selects the fixed-rate Brutal sender. See
	// WithCongestionControl and WithBandwidth.
	congestionControl string

	// bandwidth is the Brutal target rate in Mbps; it only has an effect
	// when congestionControl is "brutal". Zero falls back to the fair-share
	// controller.
	bandwidth uint64

	// initialPacketSize is the QUIC Initial packet size (the path MTU budget
	// in use before discovery). Zero keeps the safe protocol default (1280),
	// which fits every path; a larger value (e.g. 1452 on a 1500-MTU path)
	// makes big datagrams deliverable immediately, but drops the handshake on
	// paths whose MTU cannot carry it. See WithMTU.
	initialPacketSize int

	// rotationInterval, when > 0, moves the active HTTP/3 connection into
	// draining after this duration so new streams open on a fresh connection
	// while in-flight streams finish gracefully.
	rotationInterval time.Duration

	// capsuleFallback enables RFC 9297 DATAGRAM capsule fallback on send for
	// payloads larger than maxDatagramSize (up to 65535 bytes) or when QUIC
	// datagrams are rejected with DatagramTooLargeError.
	capsuleFallback bool

	// h3Transport is created once per Client and reused across reconnects,
	// stream-limit expansions, and rotations with DisableCompression enabled.
	h3Transport *http3.Transport

	mu          sync.Mutex
	active      *h3ConnSlot
	draining    map[*h3ConnSlot]struct{}
	dialing     *dialOffer
	closeCtx    context.Context
	closeCancel context.CancelFunc
	closed      bool
	alive       atomic.Bool
}

// dialQuicConfig returns a per-connection quic.Config clone with a fresh
// initial congestion controller so reconnects never reuse a stateful sender
// whose packet-number queue still reflects the previous connection.
func (c *Client) dialQuicConfig(remoteAddr net.Addr) *quic.Config {
	cfg := c.quicConf.Clone()
	if c.congestionControl == "brutal" && c.bandwidth > 0 {
		cfg.InitialCongestionControl = congestion.NewBrutalSenderWithBandwidth(c.bandwidth)
	} else {
		cfg.InitialCongestionControl = congestion.NewInitialSender(c.congestionControl, remoteAddr)
	}
	return cfg
}

// Option customizes a Client.
type Option func(*Client)

// WithAuthority overrides the :authority pseudo header value.
func WithAuthority(authority string) Option {
	return func(c *Client) { c.authority = authority }
}

// WithBasicAuth configures HTTP Basic Proxy-Authorization credentials sent on
// every CONNECT and CONNECT-UDP request. Leaving both username and password
// empty disables authentication (the default).
func WithBasicAuth(username, password string) Option {
	return func(c *Client) {
		if strings.Contains(username, ":") {
			c.authErr = errors.New("masque: basic auth username must not contain ':'")
			return
		}
		if username == "" && password == "" {
			c.proxyAuth = ""
			c.authErr = nil
			return
		}
		c.authErr = nil
		c.proxyAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
	}
}

// WithQuicV2 offers QUIC v2 first (RFC 9369), with v1 kept for fallback.
func WithQuicV2(prefer bool) Option {
	return func(c *Client) { c.preferV2 = prefer }
}

// WithZeroRTT opts into QUIC 0-RTT: on a resumed session the first CONNECT or
// CONNECT-UDP request rides in early data, saving one round trip to the proxy.
//
// Early data is replayable by an observer, so this stays opt-in per outbound.
// It also needs the proxy to accept 0-RTT (quic.Config.Allow0RTT, which
// http3.Server enables by default); when the proxy refuses, the request is
// retried once on a fresh connection without early data.
func WithZeroRTT() Option {
	return func(c *Client) { c.zeroRTT = true }
}

// WithMTU sets the QUIC Initial packet size, i.e. the path MTU budget this
// client starts from (before MTU discovery). Use it when the path is known to
// carry 1500-byte datagrams (link parameter mtu=1452) so that datagrams up to
// the relay cap are deliverable from the first packet instead of after path
// MTU discovery converges.
//
// Leave it unset on unknown paths: an oversized Initial packet is dropped by
// any hop whose MTU is smaller and the handshake never completes
// ("timeout: no recent network activity").
func WithMTU(mtu int) Option {
	return func(c *Client) { c.initialPacketSize = mtu }
}

// WithPayloadMTU derives the QUIC Initial packet size from the desired inner
// UDP payload MTU by adding conservative QUIC/IP/UDP overhead (51 bytes),
// clamped to 65535. Non-positive values are ignored.
func WithPayloadMTU(payloadMTU int) Option {
	return func(c *Client) {
		if payloadMTU <= 0 {
			return
		}
		if payloadMTU >= 65535-quicPacketOverhead {
			c.initialPacketSize = 65535
			return
		}
		c.initialPacketSize = payloadMTU + quicPacketOverhead
	}
}

// WithConnectionRotation configures proactive connection rotation: once the
// active HTTP/3 connection reaches age d, new streams open on a fresh
// connection while existing streams continue draining on the old one.
func WithConnectionRotation(d time.Duration) Option {
	return func(c *Client) { c.rotationInterval = d }
}

// WithCapsuleFallback enables RFC 9297 DATAGRAM capsule fallback on send for
// oversized UDP payloads (up to 65535 bytes) or DatagramTooLargeError.
func WithCapsuleFallback() Option {
	return func(c *Client) { c.capsuleFallback = true }
}

// WithStrictConnect makes DialContext wait for the proxy's CONNECT response
// before returning, so a rejected target (or an unreachable upstream) is
// reported as a dial error.
//
// The default is an optimistic dial: the CONNECT request is sent and
// DialContext returns immediately, with the response status validated on the
// first Read. The response only arrives after the proxy has dialed the target,
// so waiting for it serializes the QUIC handshake and the proxy's target dial
// into the dial path - two round trips where the other QUIC outbounds pay one
// (their connect is fire-and-forget). Optimistic dialing keeps the node latency
// a client measures comparable across protocols, at the cost of surfacing
// target rejections on first use instead of at dial time.
func WithStrictConnect() Option {
	return func(c *Client) { c.strictConnect = true }
}

// WithCongestionControl selects the congestion controller by name: "bbrv3"
// (the default, as for the other QUIC outbounds) or "bbr" (BBRv1); any other
// name falls back to BBRv3. Lossy long-RTT paths sometimes do better on BBRv1.
// "brutal" selects the fixed-rate Brutal sender, which requires WithBandwidth.
func WithCongestionControl(name string) Option {
	return func(c *Client) { c.congestionControl = name }
}

// WithBandwidth sets the Brutal target rate in Mbps (used only when the
// congestion controller is "brutal"). Zero keeps the fair-share controller.
func WithBandwidth(mbps uint64) Option {
	return func(c *Client) { c.bandwidth = mbps }
}

// WithPacketConnDialer routes the QUIC layer through the given packet conn
// factory, allowing MASQUE to be stacked on top of another UDP path.
func WithPacketConnDialer(fn func(ctx context.Context, addr string) (net.PacketConn, error)) Option {
	return func(c *Client) { c.dialUDP = fn }
}

// WithECH configures Encrypted Client Hello (ECH) for the MASQUE QUIC handshake.
func WithECH(opts ech.Options) Option {
	return func(c *Client) { c.echOpts = opts }
}

// WithECHState attaches a pre-constructed *ech.State so cached DNS HTTPS RR
// and retry_configs survive client reconnects.
func WithECHState(state *ech.State) Option {
	return func(c *Client) { c.ech = state }
}

// WithTLS applies unified TLS certificate/pin/mTLS/VerifyName options.
func WithTLS(opts tlscert.Options) Option {
	return func(c *Client) { c.tlsOpts = opts }
}

// WithCompiledTLS attaches a pre-compiled *tlscert.Compiled so MASQUE avoids
// re-reading or re-parsing PEM files on reconnect.
func WithCompiledTLS(compiled *tlscert.Compiled) Option {
	return func(c *Client) { c.compiledTLS = compiled }
}

// WithResolver overrides UDP address resolution for the MASQUE proxy endpoint.
func WithResolver(fn func(ctx context.Context, addr string) (*net.UDPAddr, error)) Option {
	return func(c *Client) { c.resolveUDP = fn }
}

// NewClient creates a MASQUE client targeting addr ("host:port").
func NewClient(addr string, sni string, allowInsecure bool, opts ...Option) (*Client, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("masque: invalid proxy address: %w", err)
	}
	if sni == "" {
		sni = host
	}
	win := quicwin.ForRxBytesPerSec(0)
	c := &Client{
		addr:      addr,
		authority: addr,
		tlsConf: &utls.Config{
			ServerName:         sni,
			NextProtos:         []string{http3.NextProtoH3},
			InsecureSkipVerify: allowInsecure,
		},
		quicConf: &quic.Config{
			MaxIdleTimeout:  idleTimeout,
			EnableDatagrams: true,
			// Match the other QUIC outbounds (tuic/juicity/hysteria2): BBRv3
			// from the first packet instead of quic-go's loss-sensitive
			// default, plus the netem-tuned receive windows and a keepalive.
			// Without these a long-RTT path with any loss collapses to a few
			// hundred kbit/s, which is exactly where a tunnel gets used.
			InitialStreamReceiveWindow:     win.InitialStream,
			MaxStreamReceiveWindow:         win.MaxStream,
			InitialConnectionReceiveWindow: win.InitialConn,
			MaxConnectionReceiveWindow:     win.MaxConn,
			KeepAlivePeriod:                10 * time.Second,
		},
		alive: atomic.Bool{},
	}
	c.alive.Store(true)
	for _, opt := range opts {
		opt(c)
	}
	if c.authErr != nil {
		return nil, c.authErr
	}
	c.connectUDPHeader = http.Header{
		"capsule-protocol": []string{"?1"},
	}
	if c.proxyAuth != "" {
		c.connectHeader = http.Header{
			"Proxy-Authorization": []string{c.proxyAuth},
		}
		c.connectUDPHeader["Proxy-Authorization"] = []string{c.proxyAuth}
	}

	if c.compiledTLS != nil {
		c.compiledTLS.ApplyToUTLS(c.tlsConf)
	} else if err := tlscert.ApplyUTLS(c.tlsConf, c.tlsOpts); err != nil {
		return nil, fmt.Errorf("masque: invalid tls options: %w", err)
	}
	if c.ech == nil {
		echState, err := ech.NewState(c.echOpts)
		if err != nil {
			return nil, fmt.Errorf("masque: invalid ech config: %w", err)
		}
		c.ech = echState
	}
	if c.zeroRTT {
		// 0-RTT needs a session ticket to resume from; without a cache
		// DialEarly never resumes and the request is never sent early.
		// Isolate custom TLS configs (CA/pins/mTLS) and InsecureSkipVerify
		// from the global strict cache so tickets never leak across policies.
		switch {
		case c.tlsConf.VerifyPeerCertificate != nil ||
			c.tlsConf.VerifyConnection != nil ||
			c.tlsConf.RootCAs != nil ||
			len(c.tlsConf.Certificates) > 0:
			c.tlsConf.ClientSessionCache = utls.NewLRUClientSessionCache(64)
		case c.tlsConf.InsecureSkipVerify:
			c.tlsConf.ClientSessionCache = protocol.InsecureZeroRTTSessionCache()
		default:
			c.tlsConf.ClientSessionCache = protocol.ZeroRTTSessionCache()
		}
	}
	if c.initialPacketSize > 0 {
		c.quicConf.InitialPacketSize = uint16(min(c.initialPacketSize, 65535))
	}
	if c.preferV2 {
		c.quicConf.Versions = protocol.QuicVersions(protocol.Flags_Quic_PreferV2)
	}
	c.closeCtx, c.closeCancel = context.WithCancel(context.Background())
	c.draining = make(map[*h3ConnSlot]struct{})
	c.h3Transport = &http3.Transport{
		TLSClientConfig:    c.tlsConf,
		QUICConfig:         c.quicConf,
		EnableDatagrams:    true,
		DisableCompression: true,
	}
	return c, nil
}

// ensureConn acquires an active H3 connection (used by internal tests).
func (c *Client) ensureConn(ctx context.Context) (*http3.ClientConn, error) {
	slot, err := c.acquireConn(ctx)
	if err != nil {
		return nil, err
	}
	c.releaseSlot(slot)
	return slot.h3conn, nil
}

// acquireConn returns a referenced active HTTP/3 connection slot using a
// cancelable single-flight dialOffer so concurrent callers share one handshake
// without blocking Close() or letting one canceled caller poison peers.
// Callers must pair every non-nil slot with releaseSlot.
func (c *Client) acquireConn(ctx context.Context) (*h3ConnSlot, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return nil, net.ErrClosed
		}
		var toClose *h3ConnSlot
		if c.active != nil {
			switch {
			case c.active.isDead():
				toClose = c.retireSlotLocked(c.active, true)
			case c.active.shouldRotate(time.Now()):
				toClose = c.retireSlotLocked(c.active, false)
			default:
				slot := c.active
				slot.refs.Add(1)
				c.mu.Unlock()
				return slot, nil
			}
		}
		if c.dialing != nil {
			offer := c.dialing
			c.mu.Unlock()
			toClose.closeNow()
			select {
			case <-offer.done:
				if offer.err != nil {
					if ctx.Err() == nil && offer.leaderCanceled {
						continue
					}
					if c.closeCtx.Err() != nil {
						return nil, net.ErrClosed
					}
					return nil, offer.err
				}
				continue
			case <-c.closeCtx.Done():
				return nil, net.ErrClosed
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		offer := &dialOffer{done: make(chan struct{})}
		c.dialing = offer
		zeroRTT := c.zeroRTT
		c.mu.Unlock()
		toClose.closeNow()

		dialCtx, cancelDial := context.WithCancel(ctx)
		stopClose := context.AfterFunc(c.closeCtx, cancelDial)
		slot, err := c.dialSlot(dialCtx, zeroRTT)
		stopClose()
		cancelDial()

		c.mu.Lock()
		if c.dialing == offer {
			c.dialing = nil
		}
		var discard *h3ConnSlot
		if c.closed {
			if err == nil {
				discard = slot
			}
			err = net.ErrClosed
		} else if err == nil {
			if c.active != nil {
				discard = c.retireSlotLocked(c.active, c.active.isDead())
			}
			slot.refs.Store(1)
			c.active = slot
		}
		offer.err = err
		offer.leaderCanceled = (err != nil && ctx.Err() != nil && !c.closed)
		close(offer.done)
		c.mu.Unlock()

		discard.closeNow()
		if err != nil {
			return nil, err
		}
		return slot, nil
	}
}

func (c *Client) dialSlot(ctx context.Context, zeroRTT bool) (*h3ConnSlot, error) {
	var qconn quic.Connection
	var closeUnderlay func()
	if c.dialUDP != nil {
		pconn, err := c.dialUDP(ctx, c.addr)
		if err != nil {
			return nil, fmt.Errorf("masque: dial udp: %w", err)
		}
		resolve := c.resolveUDP
		if resolve == nil {
			resolve = direct.ResolveUDPAddrContext
		}
		udpAddr, err := resolve(ctx, c.addr)
		if err != nil {
			_ = pconn.Close()
			return nil, fmt.Errorf("masque: resolve proxy: %w", err)
		}
		qt := &quic.Transport{Conn: pconn}
		qconn, err = ech.DialRetry(ctx, c.ech, c.tlsConf.ServerName, func(ctx context.Context, echList []byte) (quic.Connection, error) {
			quicConf := c.dialQuicConfig(udpAddr)
			tlsCfg, useEarly := c.attemptTLSConfig(zeroRTT, echList)
			if useEarly {
				return qt.DialEarly(ctx, udpAddr, tlsCfg, quicConf)
			}
			return qt.Dial(ctx, udpAddr, tlsCfg, quicConf)
		})
		if err != nil {
			_ = qt.Close()
			_ = pconn.Close()
			return nil, fmt.Errorf("masque: dial quic: %w", err)
		}
		closeUnderlay = sync.OnceFunc(func() {
			_ = qt.Close()
			_ = pconn.Close()
		})
		context.AfterFunc(qconn.Context(), closeUnderlay)
	} else {
		// Resolve the proxy ourselves instead of leaving it to quic.DialAddr,
		// so the lookup uses the dae mark and the configured fallback resolver
		// (and the QUIC dial gets an IPv4-first address, as before).
		resolve := c.resolveUDP
		if resolve == nil {
			resolve = direct.ResolveUDPAddrContext
		}
		udpAddr, err := resolve(ctx, c.addr)
		if err != nil {
			return nil, fmt.Errorf("masque: resolve proxy: %w", err)
		}
		var qerr error
		qconn, qerr = ech.DialRetry(ctx, c.ech, c.tlsConf.ServerName, func(ctx context.Context, echList []byte) (quic.Connection, error) {
			quicConf := c.dialQuicConfig(udpAddr)
			tlsCfg, useEarly := c.attemptTLSConfig(zeroRTT, echList)
			if useEarly {
				return quic.DialAddrEarly(ctx, udpAddr.String(), tlsCfg, quicConf)
			}
			return quic.DialAddr(ctx, udpAddr.String(), tlsCfg, quicConf)
		})
		if qerr != nil {
			return nil, fmt.Errorf("masque: dial quic: %w", qerr)
		}
	}
	h3conn := c.h3Transport.NewClientConn(qconn)
	slot := &h3ConnSlot{
		h3conn:        h3conn,
		qconn:         qconn,
		closeUnderlay: closeUnderlay,
	}
	if c.rotationInterval > 0 {
		slot.rotateAt = time.Now().Add(c.rotationInterval)
	}
	return slot, nil
}

// attemptTLSConfig returns the utls.Config and effective 0-RTT flag for one
// QUIC dial attempt. When ECH is active it clones tlsConf, disables session
// resumption (0-RTT is incompatible with ECH), and applies echList.
func (c *Client) attemptTLSConfig(zeroRTT bool, echList []byte) (*utls.Config, bool) {
	if len(echList) == 0 {
		return c.tlsConf, zeroRTT
	}
	cfg := c.tlsConf.Clone()
	cfg.ClientSessionCache = nil
	ech.ApplyUTLS(cfg, echList)
	return cfg, false
}

// retireSlotLocked removes slot from c.active (if still active). When
// forceClose is true or no references remain, slot is marked closed and
// returned for closing *after* c.mu is released. Otherwise slot is moved to
// c.draining so in-flight streams finish gracefully. Must hold c.mu.
func (c *Client) retireSlotLocked(slot *h3ConnSlot, forceClose bool) *h3ConnSlot {
	if slot == nil {
		return nil
	}
	if c.active == slot {
		c.active = nil
	}
	if slot.closed {
		return nil
	}
	slot.draining = true
	if forceClose || slot.refs.Load() == 0 {
		slot.closed = true
		delete(c.draining, slot)
		return slot
	}
	c.draining[slot] = struct{}{}
	return nil
}

func (c *Client) retireSlot(slot *h3ConnSlot, forceClose bool) {
	if slot == nil {
		return
	}
	c.mu.Lock()
	toClose := c.retireSlotLocked(slot, forceClose)
	c.mu.Unlock()
	toClose.closeNow()
}

func (c *Client) releaseSlot(slot *h3ConnSlot) {
	if slot == nil {
		return
	}
	c.mu.Lock()
	shouldClose := slot.refs.Add(-1) == 0 && slot.draining && !slot.closed
	if shouldClose {
		slot.closed = true
		delete(c.draining, slot)
	}
	c.mu.Unlock()
	if shouldClose {
		slot.closeNow()
	}
}

// openRequestStream opens a request stream on the active connection, draining
// and expanding to a fresh connection on stream-limit exhaustion, and retrying
// once when the connection died concurrently. On success the caller owns a
// reference on the returned slot and must call releaseSlot when done.
func (c *Client) openRequestStream(ctx context.Context) (http3.RequestStream, *h3ConnSlot, error) {
	return c.openRequestStreamMode(ctx, true)
}

func (c *Client) openRequestStreamMode(ctx context.Context, withDatagrams bool) (http3.RequestStream, *h3ConnSlot, error) {
	const maxAttempts = 4
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		slot, err := c.acquireConn(ctx)
		if err != nil {
			return nil, nil, err
		}
		var str http3.RequestStream
		if !withDatagrams {
			if nd, ok := any(slot.h3conn).(noDatagramStreamOpener); ok {
				if slot.activeRefs() > 1 {
					str, err = nd.TryOpenRequestStreamNoDatagrams()
				} else {
					str, err = nd.OpenRequestStreamNoDatagrams(ctx)
				}
				goto opened
			}
		}
		if slot.activeRefs() > 1 {
			if opener, ok := any(slot.h3conn).(tryRequestStreamOpener); ok {
				str, err = opener.TryOpenRequestStream()
			} else {
				probeCtx, cancelProbe := context.WithTimeout(ctx, streamLimitProbeTO)
				str, err = slot.h3conn.OpenRequestStream(probeCtx)
				cancelProbe()
				if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
					c.retireSlot(slot, false)
					c.releaseSlot(slot)
					continue
				}
			}
		} else {
			str, err = slot.h3conn.OpenRequestStream(ctx)
		}
	opened:
		if err == nil {
			return str, slot, nil
		}
		if errors.Is(err, quic.Err0RTTRejected) {
			retry := c.abandonEarlyData(slot, err)
			c.releaseSlot(slot)
			if retry && attempt < maxAttempts-1 {
				continue
			}
			return nil, nil, fmt.Errorf("masque: open stream: %w", err)
		}
		if attempt < maxAttempts-1 && slot.isDead() {
			c.retireSlot(slot, true)
			c.releaseSlot(slot)
			continue
		}
		if isStreamLimitErr(err) {
			c.retireSlot(slot, false)
			c.releaseSlot(slot)
			continue
		}
		c.releaseSlot(slot)
		return nil, nil, fmt.Errorf("masque: open stream: %w", err)
	}
	return nil, nil, fmt.Errorf("masque: open stream: exhausted connection expansion attempts")
}

// openConnectStream opens a CONNECT (op "CONNECT") or CONNECT-UDP (op
// "CONNECT-UDP") request stream on an active H3 connection, sends req and
// waits for the response headers. The stream and slot reference are left open
// for tunneling; the caller owns both.
//
// When the proxy refuses the 0-RTT early data of the connection
// (quic.Err0RTTRejected), that connection is retired and the request is retried
// once on a fresh connection that does not use early data.
func (c *Client) openConnectStream(ctx context.Context, op string, req func() *http.Request) (http3.RequestStream, *http.Response, *h3ConnSlot, error) {
	for attempt := 0; ; attempt++ {
		str, rsp, slot, err := c.tryConnectStream(ctx, op, req)
		if err == nil {
			return str, rsp, slot, nil
		}
		if attempt == 0 && c.abandonEarlyData(slot, err) {
			c.releaseSlot(slot)
			continue
		}
		c.releaseSlot(slot)
		return nil, nil, nil, err
	}
}

// tryConnectStream performs one request attempt. On error, slot (if non-nil)
// is still referenced so openConnectStream can retire it on 0-RTT rejection
// and then release the reference.
func (c *Client) tryConnectStream(ctx context.Context, op string, req func() *http.Request) (http3.RequestStream, *http.Response, *h3ConnSlot, error) {
	str, slot, err := c.openRequestStream(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = str.SetDeadline(dl)
	}
	var stopCancel func() bool
	if ctx.Done() != nil {
		stopCancel = context.AfterFunc(ctx, func() {
			str.CancelRead(0)
			str.CancelWrite(0)
		})
	}
	if err := str.SendRequestHeader(req()); err != nil {
		if stopCancel != nil {
			stopCancel()
		}
		str.CancelRead(0)
		str.CancelWrite(0)
		if ctx.Err() != nil {
			return nil, nil, slot, ctx.Err()
		}
		return nil, nil, slot, fmt.Errorf("masque: send %s: %w", op, err)
	}
	rsp, err := str.ReadResponse()
	if stopCancel != nil {
		stopCancel()
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		str.CancelRead(0)
		str.CancelWrite(0)
		return nil, nil, slot, ctxErr
	}
	if err != nil {
		str.CancelRead(0)
		str.CancelWrite(0)
		return nil, nil, slot, fmt.Errorf("masque: read %s response: %w", op, err)
	}
	_ = str.SetDeadline(time.Time{})
	return str, rsp, slot, nil
}

// abandonEarlyData turns 0-RTT off after the proxy refused the early data of
// slot, always retiring slot so a concurrently opened 0-RTT slot is never left
// poisoned in c.active. It reports whether 0-RTT was still enabled (so only the
// first observer retries).
func (c *Client) abandonEarlyData(slot *h3ConnSlot, err error) bool {
	if !errors.Is(err, quic.Err0RTTRejected) {
		return false
	}
	c.mu.Lock()
	wasZeroRTT := c.zeroRTT
	c.zeroRTT = false
	toClose := c.retireSlotLocked(slot, true)
	c.mu.Unlock()
	toClose.closeNow()
	return wasZeroRTT
}

func (c *Client) openConnectStatusStream(ctx context.Context, address string) (http3.RequestStream, int, string, *h3ConnSlot, error) {
	for attempt := 0; ; attempt++ {
		str, statusCode, status, slot, err := c.tryConnectStatusStream(ctx, address)
		if err == nil {
			return str, statusCode, status, slot, nil
		}
		if attempt == 0 && c.abandonEarlyData(slot, err) {
			c.releaseSlot(slot)
			continue
		}
		c.releaseSlot(slot)
		return nil, 0, "", nil, err
	}
}

func (c *Client) sendTCPConnectHeader(str http3.RequestStream, address string) error {
	if sender, ok := str.(connectRequestSender); ok {
		return sender.SendConnectRequest(address, c.connectHeader)
	}
	return str.SendRequestHeader(&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: address},
		Host:   address,
		Header: c.connectHeader,
	})
}

func (c *Client) tryConnectStatusStream(ctx context.Context, address string) (http3.RequestStream, int, string, *h3ConnSlot, error) {
	str, slot, err := c.openRequestStreamMode(ctx, false)
	if err != nil {
		return nil, 0, "", nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = str.SetDeadline(dl)
	}
	var stopCancel func() bool
	if ctx.Done() != nil {
		stopCancel = context.AfterFunc(ctx, func() {
			str.CancelRead(0)
			str.CancelWrite(0)
		})
	}
	if err := c.sendTCPConnectHeader(str, address); err != nil {
		if stopCancel != nil {
			stopCancel()
		}
		str.CancelRead(0)
		str.CancelWrite(0)
		if ctx.Err() != nil {
			return nil, 0, "", slot, ctx.Err()
		}
		return nil, 0, "", slot, fmt.Errorf("masque: send CONNECT: %w", err)
	}
	var statusCode int
	var status string
	if sr, ok := str.(connectStatusReader); ok {
		statusCode, status, err = sr.ReadConnectStatus()
	} else {
		var rsp *http.Response
		rsp, err = str.ReadResponse()
		if err == nil {
			statusCode = rsp.StatusCode
			status = rsp.Status
		}
	}
	if stopCancel != nil {
		stopCancel()
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		str.CancelRead(0)
		str.CancelWrite(0)
		return nil, 0, "", slot, ctxErr
	}
	if err != nil {
		str.CancelRead(0)
		str.CancelWrite(0)
		return nil, 0, "", slot, &connectReadError{err: err}
	}
	_ = str.SetDeadline(time.Time{})
	return str, statusCode, status, slot, nil
}

// DialContext opens a TCP tunnel via a plain HTTP/3 CONNECT to address.
func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" {
		return nil, fmt.Errorf("masque: unsupported network %q, only tcp", network)
	}
	// Optimistic dial: send the CONNECT and return without waiting for the
	// response, which the proxy only sends after it has dialed the target.
	// tcpConn.Read validates the status before handing over any data, and
	// turns 0-RTT off if the proxy rejected the early data.
	if !c.strictConnect {
		for attempt := 0; ; attempt++ {
			str, slot, err := c.openRequestStreamMode(ctx, false)
			if err != nil {
				return nil, err
			}
			var stop func() bool
			if ctx.Done() != nil {
				stop = context.AfterFunc(ctx, func() {
					str.CancelRead(0)
					str.CancelWrite(0)
				})
			}
			err = c.sendTCPConnectHeader(str, address)
			if stop != nil {
				stop()
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				str.CancelRead(0)
				str.CancelWrite(0)
				c.releaseSlot(slot)
				return nil, ctxErr
			}
			if err != nil {
				str.CancelRead(0)
				str.CancelWrite(0)
				if attempt == 0 && c.abandonEarlyData(slot, err) {
					c.releaseSlot(slot)
					continue
				}
				c.releaseSlot(slot)
				return nil, fmt.Errorf("masque: send CONNECT: %w", err)
			}
			return &tcpConn{
				RequestStream: str,
				localAddr:     emptyTCPAddr,
				remoteAddr:    emptyTCPAddr,
				cli:           c,
				slot:          slot,
			}, nil
		}
	}
	str, statusCode, status, slot, err := c.openConnectStatusStream(ctx, address)
	if err != nil {
		return nil, err
	}
	if statusCode < 200 || statusCode > 299 {
		str.CancelRead(0)
		str.CancelWrite(0)
		c.releaseSlot(slot)
		return nil, fmt.Errorf("masque: CONNECT rejected: %s", status)
	}
	return &tcpConn{
		RequestStream:     str,
		localAddr:         emptyTCPAddr,
		remoteAddr:        emptyTCPAddr,
		responseValidated: true,
		cli:               c,
		slot:              slot,
	}, nil
}

var (
	emptyTCPAddr = &net.TCPAddr{}
	emptyUDPAddr = &net.UDPAddr{}
)

// ListenPacket creates a UDP packet conn whose datagrams travel over
// per-target CONNECT-UDP streams on the shared H3 connection.
func (c *Client) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, net.ErrClosed
	}
	pctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	return &packetConn{
		client: c,
		ctx:    pctx,
		cancel: cancel,
		flows:  make(map[netip.AddrPort]*udpFlow),
		readCh: make(chan datagramMsg, 64),
	}, nil
}

// Close tears down all active/draining H3 connections, underlay sockets, and
// the shared http3.Transport without holding c.mu across blocking closes.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.alive.Store(false)
	var toClose []*h3ConnSlot
	if c.active != nil {
		if s := c.retireSlotLocked(c.active, true); s != nil {
			toClose = append(toClose, s)
		}
	}
	for s := range c.draining {
		if !s.closed {
			s.closed = true
			toClose = append(toClose, s)
		}
		delete(c.draining, s)
	}
	c.dialing = nil
	closeCancel := c.closeCancel
	tr := c.h3Transport
	c.mu.Unlock()

	if closeCancel != nil {
		closeCancel()
	}
	var err error
	for _, s := range toClose {
		if s.h3conn != nil {
			if cerr := s.h3conn.CloseWithError(0, "client closed"); err == nil && cerr != nil {
				err = cerr
			}
		}
		if s.closeUnderlay != nil {
			s.closeUnderlay()
		}
	}
	if tr != nil {
		if terr := tr.Close(); err == nil && terr != nil {
			err = terr
		}
	}
	return err
}

// Alive reports whether the client is usable.
func (c *Client) Alive() bool { return c.alive.Load() }

// udpPath builds the RFC 9298 CONNECT-UDP URI path for a target.
func udpPath(targetHost string, targetPort int) string {
	// RFC 9298 section 3.2: the host is percent-encoded (IPv6 colons, etc.).
	escaped := url.PathEscape(strings.Trim(targetHost, "[]"))
	// RFC 9298 section 3.2 percent-encodes the host: PathEscape leaves the
	// colon (a pchar) untouched, so IPv6 literals must be escaped by hand.
	escaped = strings.ReplaceAll(escaped, ":", "%3A")
	return udpPathPrefix + escaped + "/" + fmt.Sprint(targetPort) + "/"
}
