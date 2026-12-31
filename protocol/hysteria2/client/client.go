package client

import (
	"context"
	"net"
	"net/http"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/daeuniverse/outbound/pkg/oops"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/netproxy"
	outproto "github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/hysteria2/internal/protocol"
	"github.com/daeuniverse/outbound/protocol/hysteria2/internal/utils"
	"github.com/daeuniverse/outbound/protocol/hysteria2/obfs"
	"github.com/daeuniverse/outbound/protocol/hysteria2/udphop"
	"github.com/daeuniverse/outbound/protocol/tuic/congestion"

	"github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/http3"
)

const (
	closeErrCodeProtocolError = 0x101 // HTTP3 ErrCodeGeneralProtocolError
)

type Client struct {
	config *Config
	addrs  *common.AddrCache // nil when config.ServerAddr is empty: frozen candidates

	mu            sync.Mutex
	pktConn       net.PacketConn
	conn          quic.Connection
	udpSM         *udpSessionManager
	connectCancel context.CancelFunc // set during Connect, so Disconnect can abort the handshake
	// connectGen increments on every Connect while holding the lock; the
	// teardown defer compares its generation to detect that a newer
	// overlapping connect has superseded it (CancelFunc is not comparable).
	connectGen int
}

func NewClient(config *Config) (*Client, error) {
	if err := config.verifyAndFill(); err != nil {
		return nil, err
	}
	c := &Client{
		config: config,
	}
	if config.ServerAddr != "" {
		c.addrs = common.NewAddrCache(config.Addrs, config.addrResolver())
	}
	return c, nil
}

// TLSServerName returns the configured TLS SNI ServerName.
func (c *Client) TLSServerName() string {
	return c.config.TLSConfig.ServerName
}

// openStreamWithAddrs opens a QUIC stream and captures the underlying
// connection's local/remote addresses atomically with the stream open,
// avoiding races if c.conn is replaced or closed before DialConn finishes.
func (c *Client) openStreamWithAddrs(ctx context.Context) (*utils.QStream, net.Addr, net.Addr, error) {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return nil, nil, nil, net.ErrClosed
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	return &utils.QStream{Stream: stream}, conn.LocalAddr(), conn.RemoteAddr(), nil
}

func (c *Client) DialConn(stream *utils.QStream, addr string, dialDeadline time.Time) (net.Conn, error) {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return nil, net.ErrClosed
	}
	return c.dialConn(stream, addr, dialDeadline, conn.LocalAddr(), conn.RemoteAddr())
}

func (c *Client) dialConn(stream *utils.QStream, addr string, dialDeadline time.Time, localAddr, remoteAddr net.Addr) (net.Conn, error) {
	if !dialDeadline.IsZero() {
		_ = stream.SetDeadline(dialDeadline)
	}
	// Send request
	err := protocol.WriteTCPRequest(stream, addr)
	if err != nil {
		return nil, err
	}
	if c.config.FastOpen {
		// Don't wait for the response when fast open is enabled.
		// Return the connection immediately, defer the response handling
		// to the first Read() call. Keep the dial deadline armed on the
		// stream until the response is consumed, independently of caller
		// deadlines.
		return &tcpConn{
			Orig:             stream,
			PseudoLocalAddr:  localAddr,
			PseudoRemoteAddr: remoteAddr,
			Established:      false,
			dialDeadline:     dialDeadline,
		}, nil
	}
	// Read response
	ok, msg, err := protocol.ReadTCPResponse(stream)
	if err != nil {
		return nil, err
	}
	if !dialDeadline.IsZero() {
		_ = stream.SetDeadline(time.Time{})
	}
	if !ok {
		return nil, oops.In("Hysteria2").Errorf("from remote: %v", msg)
	}
	return &tcpConn{
		Orig:             stream,
		PseudoLocalAddr:  localAddr,
		PseudoRemoteAddr: remoteAddr,
		Established:      true,
	}, nil
}

func (c *Client) ListenPacket(_ context.Context, _ string) (net.PacketConn, error) {
	c.mu.Lock()
	udpSM := c.udpSM
	c.mu.Unlock()
	if udpSM == nil {
		return nil, oops.In("Hysteria2").New("UDP not enabled")
	}
	return udpSM.NewUDP()
}

func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	// dialDeadline is the dial ctx deadline, kept armed across the
	// fast-open return so the deferred response read stays bounded.
	dialDeadline, _ := ctx.Deadline()
	switch network {
	case "tcp":
		stream, localAddr, remoteAddr, err := c.openStreamWithAddrs(ctx)
		if err != nil {
			return nil, err
		}
		conn, err := c.dialConn(stream, address, dialDeadline, localAddr, remoteAddr)
		if err != nil {
			stream.Close()
			return nil, err
		}
		return conn, nil
	case "udp":
		conn, err := c.ListenPacket(ctx, address)
		if err != nil {
			return nil, err
		}
		return &netproxy.BindPacketConn{
			PacketConn: conn,
			Address:    netproxy.NewAddr("udp", address),
		}, nil
	default:
		return nil, oops.Errorf("unsupported network: %s", network)
	}
}

// HopPort migrates the live connection to a new random endpoint port right
// away (hysteria2 port hopping) without rebuilding the QUIC connection, so a
// caller can retry a request that just failed on a different port. It reports
// whether a hop was possible: false when port hopping is disabled or the
// client is not connected.
//
// This is called from the dae side: its connectivity check re-rolls the port
// after a failed probe, through the netproxy.Dialer it holds (PortHopper),
// so a retry does not land on the same blocked or lossy port.
func (c *Client) HopPort() bool {
	c.mu.Lock()
	pktConn := c.pktConn
	c.mu.Unlock()
	if pktConn == nil {
		return false
	}
	// The trigger is derived on demand from the live packet conn: an
	// untagged conn answers directly, an obfuscated one forwards the call to
	// the hop conn it wraps.
	if hopper, ok := pktConn.(interface{ HopNow() bool }); ok {
		return hopper.HopNow()
	}
	return false
}

func (c *Client) Alive() bool {
	if !c.config.NextDialer.Alive() {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return false
	}
	if c.conn.Context().Err() != nil {
		return false
	}
	if c.udpSM != nil {
		if c.udpSM.IsClosed() {
			return false
		}
	}
	return true
}

// Handshake tuning for port-hopping retries. The outer context is the
// full dial budget (8s by default). When port hopping is enabled and
// the random port udphop picks first happens to have no hy2 server
// listening, the QUIC handshake times out silently. We rebuild udphop
// (it re-rolls the port) and try again, up to handshakeMaxAttempts
// times, each attempt bounded by handshakeAttemptTimeout.
//
// Total: 3 × 2.5s = 7.5s, fits inside the 8s outer budget.
const (
	handshakeMaxAttempts    = 3
	handshakeAttemptTimeout = 2500 * time.Millisecond
)

// dialOutcome is the result of a successful dial on a single candidate address.
type dialOutcome struct {
	pktConn    net.PacketConn
	conn       quic.EarlyConnection
	resp       *http.Response // non-nil on success; consumed by applyPostHandshake or teardown
	hsDuration time.Duration
}

// teardownDialOutcome closes a successful-but-unused dial outcome.
func teardownDialOutcome(r dialOutcome) {
	if r.resp != nil {
		r.resp.Body.Close()
	}
	closeState(r.pktConn, r.conn, nil)
}

func (c *Client) Connect() (err error) {
	if c.config.NextDialer != nil {
		if cerr := c.config.NextDialer.Connect(); cerr != nil {
			return cerr
		}
	}
	// Tear down any existing connection while holding the lock, and cancel a
	// still-in-flight previous handshake (e.g. an overlapping Connect from
	// another check-option loop): without the cancel it would burn its full
	// dial budget. Its failure cleanup is generation-guarded below, so it
	// cannot touch the tunnel this connect is about to build.
	c.mu.Lock()
	c.close()
	if c.connectCancel != nil {
		c.connectCancel()
	}

	// Create a context that combines the dial timeout (8s) with
	// cancellation by Disconnect. The timeout still bounds the
	// handshake when Disconnect is not called.
	ctx, cancel := context.WithTimeout(context.Background(), netproxy.DialTimeout)
	c.connectCancel = cancel
	c.connectGen++
	myGen := c.connectGen
	c.mu.Unlock()

	// Report the connect outcome so the candidate cache knows whether to
	// keep serving the current list or force a re-resolution next time.
	// Registered before the teardown defer, so it runs after err is final.
	defer c.reportConnect(err == nil)

	// Declared before the defer so the cleanup can do the generational
	// pointer check against this attempt's outcome.
	var outcome dialOutcome

	defer func() {
		cancel()

		// Re-acquire the lock to commit or tear down state.
		c.mu.Lock()
		// Generational guard: only tear down state this connect committed.
		// outcome.pktConn is non-nil iff the handshake produced resources;
		// if a newer overlapping connect has already replaced c.pktConn,
		// closing unconditionally here would kill the newer tunnel.
		if err != nil && outcome.pktConn != nil && c.pktConn == outcome.pktConn {
			c.close()
		}
		// Likewise only clear the cancel func while this generation is
		// still the newest — a newer connect may have already replaced it.
		if c.connectGen == myGen {
			c.connectCancel = nil
		}
		c.mu.Unlock()
	}()

	// Candidate list for this attempt: refreshed per TTL / after a failed
	// connect when the server address is re-resolvable, otherwise the
	// build-time snapshot.
	addrs, aerr := c.candidates()
	if aerr != nil {
		err = aerr
		return err
	}

	var derr error
	if addrs[0].Network() != "udphop" {
		outcome, derr = c.connectSinglePort(ctx, addrs)
	} else {
		outcome, derr = c.connectPortHopping(ctx, addrs)
	}
	if derr != nil {
		err = derr
		return err
	}

	// Apply post-handshake config to the single winner. This runs outside the
	// race so it's only ever applied to the winner, never by concurrent losers.
	udpSM, aerr := c.applyPostHandshake(outcome.resp, outcome.conn)
	if aerr != nil {
		closeState(outcome.pktConn, outcome.conn, nil)
		err = aerr
		return err
	}

	// Commit the new connection state atomically under the lock, verifying
	// that neither Disconnect() nor a newer Connect() superseded this attempt.
	c.mu.Lock()
	if c.connectGen != myGen || ctx.Err() != nil {
		c.mu.Unlock()
		closeState(outcome.pktConn, outcome.conn, udpSM)
		err = context.Canceled
		return err
	}
	c.pktConn = outcome.pktConn
	c.conn = outcome.conn
	c.udpSM = udpSM
	c.mu.Unlock()

	// Report only after the winning handshake has been committed (not for
	// losing happy-eyeballs legs or superseded connects), and outside c.mu.
	outproto.ReportHandshake(c.config.ServerAddr, outcome.hsDuration)

	return nil
}

// candidates returns the address list to race this connect attempt with:
// refreshed (per TTL / after a failed connect) when the server address is
// re-resolvable, otherwise the frozen build-time snapshot.
func (c *Client) candidates() ([]net.Addr, error) {
	if c.addrs == nil {
		return c.config.Addrs, nil
	}
	return c.addrs.Get()
}

// reportConnect feeds the connect outcome back into the candidate cache.
func (c *Client) reportConnect(success bool) {
	if c.addrs != nil {
		c.addrs.Report(success)
	}
}

// connectSinglePort races a single handshake across all candidate addresses
// (happy-eyeballs). No retry per address: if a single port doesn't work on any
// address, the user must fix the URL. On success returns the winner's pktConn
// and quic connection; the caller commits them under the Client lock.
func (c *Client) connectSinglePort(ctx context.Context, addrs []net.Addr) (dialOutcome, error) {
	return common.Race(ctx, addrs, c.dialSinglePortAddr, teardownDialOutcome)
}

// dialSinglePortAddr performs one handshake on one non-port-hopping address.
// On error it closes its own pktConn before returning.
func (c *Client) dialSinglePortAddr(ctx context.Context, addr net.Addr) (dialOutcome, error) {
	return ech.DialRetry(ctx, c.config.ECH, c.config.TLSConfig.ServerName, func(ctx context.Context, echList []byte) (dialOutcome, error) {
		attemptCtx, attemptCancel := context.WithTimeout(ctx, handshakeAttemptTimeout)
		defer attemptCancel()

		pktConn, err := c.config.NextDialer.ListenPacket(attemptCtx, addr.String())
		if err != nil {
			return dialOutcome{}, err
		}
		if c.config.ObfsPassword != "" {
			wrapped, werr := obfs.WrapPacketConnSalamander(pktConn, []byte(c.config.ObfsPassword))
			if werr != nil {
				pktConn.Close()
				return dialOutcome{}, werr
			}
			pktConn = wrapped
		}

		hsStart := time.Now()
		conn, resp, herr := c.tryHandshake(attemptCtx, pktConn, addr, echList)
		if herr != nil {
			pktConn.Close()
			return dialOutcome{}, herr
		}

		return dialOutcome{pktConn: pktConn, conn: conn, resp: resp, hsDuration: time.Since(hsStart)}, nil
	})
}

// connectPortHopping races the port-hopping handshake across all candidate
// addresses (happy-eyeballs). Each address runs the retry loop independently,
// re-rolling a random port on every attempt. The first address whose handshake
// completes wins; the others are torn down.
func (c *Client) connectPortHopping(ctx context.Context, addrs []net.Addr) (dialOutcome, error) {
	return common.Race(ctx, addrs, func(ctx context.Context, addr net.Addr) (dialOutcome, error) {
		udpHopAddr, ok := addr.(*udphop.UDPHopAddr)
		if !ok {
			return dialOutcome{}, oops.In("HTTP3 Handshake").
				New("hysteria2: port-hopping address has unexpected type")
		}
		return c.dialPortHoppingAddr(ctx, udpHopAddr)
	}, teardownDialOutcome)
}

// dialPortHoppingAddr retries the QUIC handshake up to handshakeMaxAttempts
// times on a single port-hopping address, each attempt re-rolling a random
// port from the range. On error it closes its own pktConn before returning.
func (c *Client) dialPortHoppingAddr(ctx context.Context, udpHopAddr *udphop.UDPHopAddr) (dialOutcome, error) {
	// The dialFunc captured by udphop outlives the handshake budget: the hop
	// goroutine invokes it on every periodic hop for the lifetime of the
	// connection. It must NOT capture ctx (the race/dial budget), which is
	// cancelled as soon as the race concludes — that would silently stop all
	// future port hops. UDP dialing is non-blocking, so a background context
	// is safe: the hop loop itself is bounded by the udphop's own ctx.
	dialFunc := func(addr net.Addr) (net.Conn, error) {
		return c.config.NextDialer.DialContext(context.Background(), "udp", addr.String())
	}

	var echList []byte
	if c.config.ECH != nil {
		var err error
		echList, err = c.config.ECH.Resolve(ctx, c.config.TLSConfig.ServerName)
		if err != nil {
			return dialOutcome{}, err
		}
	}
	echRetried := false

	var pktConn net.PacketConn
	var lastErr error
	for attempt := 0; attempt < handshakeMaxAttempts; attempt++ {
		if ctxErr := ctx.Err(); ctxErr != nil {
			if lastErr == nil {
				lastErr = ctxErr
			}
			break
		}

		// Drop any previous attempt's resources before constructing a fresh one.
		if pktConn != nil {
			pktConn.Close()
			pktConn = nil
		}

		attemptCtx, attemptCancel := context.WithTimeout(ctx, handshakeAttemptTimeout)

		var err error
		pktConn, err = udphop.NewUDPHopPacketConn(
			udpHopAddr,
			c.config.UDPHopInterval,
			dialFunc,
		)
		if err != nil {
			attemptCancel()
			lastErr = err
			continue
		}
		if c.config.ObfsPassword != "" {
			opc, oerr := obfs.WrapPacketConnSalamander(pktConn, []byte(c.config.ObfsPassword))
			if oerr != nil {
				attemptCancel()
				pktConn.Close()
				pktConn = nil
				lastErr = oerr
				continue
			}
			pktConn = opc
		}

		hsStart := time.Now()
		conn, resp, herr := c.tryHandshake(attemptCtx, pktConn, udpHopAddr, echList)
		attemptCancel()
		if herr != nil {
			lastErr = herr
			pktConn.Close()
			pktConn = nil
			if retryList, ok := c.config.ECH.HandleRejection(c.config.TLSConfig.ServerName, herr); ok {
				if echRetried {
					break
				}
				echRetried = true
				echList = retryList
				if attempt == handshakeMaxAttempts-1 {
					attempt--
				}
			}
			continue
		}

		// Handshake succeeded — return the outcome. applyPostHandshake runs
		// once on the race winner (outside the race) to avoid concurrent
		// access to c.udpSM.
		return dialOutcome{pktConn: pktConn, conn: conn, resp: resp, hsDuration: time.Since(hsStart)}, nil
	}

	if lastErr != nil {
		return dialOutcome{}, oops.In("HTTP3 Handshake").
			With("attempts", handshakeMaxAttempts).
			With("portHopping", true).
			Wrap(lastErr)
	}
	return dialOutcome{}, oops.In("HTTP3 Handshake").
		With("attempts", handshakeMaxAttempts).
		With("portHopping", true).
		New("hysteria2: no port in range responded within dial budget")
}

// tryHandshake performs one QUIC dial + auth HTTP roundtrip on the given
// pktConn (with the given remote address). On success it returns the live
// quic connection and the auth response. On failure it releases the QUIC
// connection it may have established, so the caller only has to close pktConn.
//
// pktConn and remoteAddr are passed explicitly (rather than read from
// c.pktConn / c.config.Addr) so multiple attempts can run in parallel
// without trampling each other's state.
// The first result is deliberately unnamed: the connection is carried in
// `established` instead, because a return statement assigns the named results
// (nil on every failure path) *before* the deferred cleanup runs, which would
// hide the handle exactly when it is needed.
func (c *Client) tryHandshake(ctx context.Context, pktConn net.PacketConn, remoteAddr net.Addr, echList []byte) (_ quic.EarlyConnection, resp *http.Response, err error) {
	var (
		estMu       sync.Mutex
		established quic.EarlyConnection
		aborted     bool
		dialCancel  context.CancelFunc
		dialWG      sync.WaitGroup
	)
	// A connection established by a failed attempt must not outlive it: the
	// caller owns only pktConn, so an orphan would keep its run loop writing to
	// a socket that is about to be closed (destroyed with a raw "use of closed
	// network connection", holding its fd and goroutines until the idle
	// timeout). This happens on every happy-eyeballs race, where the losing
	// attempt is torn down as soon as the winner returns.
	defer func() {
		if err != nil {
			estMu.Lock()
			aborted = true
			cancel := dialCancel
			estMu.Unlock()
			if cancel != nil {
				cancel()
			}
			// Wait for any in-flight Dial callback to exit before returning, so
			// the caller never closes pktConn while quic.DialEarly is still
			// using it or racing on `established`.
			dialWG.Wait()
			estMu.Lock()
			qc := established
			established = nil
			estMu.Unlock()
			if qc != nil {
				qc.CloseWithError(closeErrCodeProtocolError, "")
			}
		}
	}()
	rt := &http3.Transport{
		TLSClientConfig: &c.config.TLSConfig,
		QUICConfig:      c.dialQUICConfig(remoteAddr),
		Dial: func(dialCtx context.Context, _ string, tlsCfg *utls.Config, cfg *quic.Config) (quic.EarlyConnection, error) {
			estMu.Lock()
			if aborted {
				estMu.Unlock()
				return nil, context.Canceled
			}
			dctx, cancel := context.WithCancel(dialCtx)
			dialCancel = cancel
			dialWG.Add(1)
			estMu.Unlock()
			defer func() {
				estMu.Lock()
				dialCancel = nil
				estMu.Unlock()
				cancel()
				dialWG.Done()
			}()

			if len(c.config.TLSConfig.NextProtos) > 0 {
				tlsCfg.NextProtos = c.config.TLSConfig.NextProtos
			}
			if len(echList) > 0 {
				tlsCfg = tlsCfg.Clone()
				ech.ApplyUTLS(tlsCfg, echList)
			}
			qc, derr := quic.DialEarly(dctx, pktConn, remoteAddr, tlsCfg, cfg)
			if derr != nil {
				return nil, derr
			}
			estMu.Lock()
			if aborted {
				estMu.Unlock()
				qc.CloseWithError(closeErrCodeProtocolError, "")
				return nil, context.Canceled
			}
			prev := established
			established = qc
			estMu.Unlock()
			if prev != nil {
				prev.CloseWithError(closeErrCodeProtocolError, "")
			}
			return qc, nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, protocol.AuthURL, nil)
	if err != nil {
		return nil, nil, oops.
			In("HTTP3 handshake").
			WithContext(ctx).
			Wrapf(err, "failed to create HTTP request")
	}
	req.Header = make(http.Header)
	protocol.AuthRequestToHeader(req.Header, protocol.AuthRequest{
		Auth: c.config.Auth,
		Rx:   c.config.BandwidthConfig.MaxRx,
	})
	resp, err = rt.RoundTrip(req)
	if err != nil {
		return nil, nil, oops.In("HTTP3 Handshake").Wrap(err)
	}
	if resp.StatusCode != protocol.StatusAuthOK {
		resp.Body.Close()
		return nil, nil, oops.Errorf("authentication error, HTTP status code: %v", resp.StatusCode)
	}
	estMu.Lock()
	qc := established
	estMu.Unlock()
	return qc, resp, nil
}

// dialQUICConfig returns a per-attempt quic.Config clone with a fresh initial
// congestion controller so happy-eyeballs candidates, port-hopping retries,
// and reconnects never share one stateful sender (or race on http3.Transport's
// in-place QUICConfig adjustments).
func (c *Client) dialQUICConfig(remoteAddr net.Addr) *quic.Config {
	cfg := c.config.QUICConfig.Clone()
	if cfg.InitialCongestionControl == nil {
		cfg.InitialCongestionControl = congestion.NewInitialSender("", ccPacketSizeAddr(remoteAddr))
	}
	return cfg
}

// ccPacketSizeAddr adapts a remote address (including *udphop.UDPHopAddr) so
// the congestion controller can derive its initial packet size from the IP
// family.
func ccPacketSizeAddr(addr net.Addr) net.Addr {
	if hop, ok := addr.(*udphop.UDPHopAddr); ok && hop.IP != nil {
		return &net.UDPAddr{IP: hop.IP}
	}
	return addr
}

// applyPostHandshake configures congestion control and the optional UDP
// session manager based on the auth response. It returns the newly-created
// session manager (nil when UDP is disabled) so the caller can commit it
// atomically with the connection under the client lock — writing c.udpSM here
// would race with Alive/Disconnect/ListenPacket, which read it under the lock.
func (c *Client) applyPostHandshake(resp *http.Response, conn quic.Connection) (udpSM *udpSessionManager, err error) {
	authResp := protocol.AuthResponseFromHeader(resp.Header)
	if !authResp.RxAuto {
		// actualTx = min(serverRx, clientTx)
		actualTx := authResp.Rx
		if actualTx == 0 || actualTx > c.config.BandwidthConfig.MaxTx {
			// Server doesn't have a limit, or our clientTx is smaller than serverRx
			actualTx = c.config.BandwidthConfig.MaxTx
		}
		if actualTx > 0 {
			// The server pinned the bandwidth, so switch to brutal now.
			// BBRv3 (the fallback for every other case, including RxAuto and
			// "we don't know our own bandwidth") is already installed at dial
			// time via QUICConfig.InitialCongestionControl, so the BBR path
			// needs no post-handshake swap at all.
			congestion.UseBrutal(conn, actualTx)
		}
	}
	resp.Body.Close()

	if authResp.UDPEnabled {
		udpSM = newUDPSessionManager(conn)
	}
	return udpSM, nil
}

func (c *Client) Disconnect() error {
	// Bump connectGen and cancel any in-flight Connect() so it cannot commit
	// resources after Disconnect() returns.
	c.mu.Lock()
	c.connectGen++
	if c.connectCancel != nil {
		c.connectCancel()
	}
	c.close()
	c.mu.Unlock()
	if c.config.NextDialer != nil {
		return c.config.NextDialer.Disconnect()
	}
	return nil
}

func (c *Client) close() {
	pktConn, conn, udpSM := c.pktConn, c.conn, c.udpSM
	c.pktConn, c.conn, c.udpSM = nil, nil, nil
	closeState(pktConn, conn, udpSM)
}

// closeState releases one generation of tunnel resources in dependency order:
// the QUIC connection first, then its UDP session manager, the packet conn
// last.
//
// The order matters. quic-go writes to the packet conn from its own send loop
// and turns a write error into the connection's close error (sendQueue.Run ->
// destroyImpl), which every later SendDatagram/OpenStream then returns
// verbatim. A hop conn answers net.ErrClosed once its ctx is cancelled, so
// taking the packet conn away while the connection is still live poisons it
// with "use of closed network connection" — and every datagram packed but not
// yet sent fails with it. CloseWithError returns only after the send loop has
// stopped (sendQueue.Close waits for it), so nothing above can write once it
// does.
func closeState(pktConn net.PacketConn, conn quic.Connection, udpSM *udpSessionManager) {
	if conn != nil {
		conn.CloseWithError(closeErrCodeProtocolError, "")
	}
	if udpSM != nil {
		udpSM.Close()
	}
	if pktConn != nil {
		pktConn.Close()
	}
}
