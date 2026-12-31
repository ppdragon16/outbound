package anytls

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pkg/coalesce"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/infra/socks"
	transportTls "github.com/daeuniverse/outbound/transport/tls"
)

func init() {
	protocol.Register("anytls", NewDialer)
}

type Dialer struct {
	protocol.StatelessDialer
	proxyAddress string
	key          []byte
	tlsConfig    *utls.Config
	utlsID       *utls.ClientHelloID
	fragment     transportTls.FragmentConfig
	ech          *ech.State
	skipTLS      bool

	sessionCounter atomic.Uint64

	mu           sync.Mutex
	sessions     map[uint64]*session // all live sessions (idle + active)
	idleSessions map[uint64]*session // idle pool, a subset of sessions

	idleSessionCheckInterval time.Duration
	idleSessionTimeout       time.Duration
	minIdleSession           int
	maxIdleSession           int

	// sessionAsConn switches TCP dialing to the session-as-conn fast path
	// (session.newDirectConn): the checked-out session is handed to the
	// caller as a net.Conn and its TCP stream is read inline, without the
	// run() dispatch loop or stream objects. Sessions for this mode are
	// never started with run(), so the two paths cannot share a session.
	// UDP still runs on the classic stream path via a dedicated session
	// that is created lazily and shared by all packet conns of this dialer.
	sessionAsConn bool

	udpMu             sync.Mutex
	udpSession        *session // stream-path session dedicated to UDP (lazy)
	heartbeatInterval time.Duration

	// replenishing guards the background replenishment goroutine so only
	// one runs at a time.
	replenishing atomic.Bool

	ctx    context.Context
	cancel context.CancelFunc
}

const (
	defaultIdleSessionCheckInterval = 30 * time.Second
	defaultIdleSessionTimeout       = 60 * time.Second
	defaultMinIdleSession           = 10
)

func NewDialer(ParentDialer netproxy.Dialer, header protocol.Header) (netproxy.Dialer, error) {
	sum := sha256.Sum256([]byte(header.Password))

	// Read AnyTLS-specific config from Feature1, with defaults.
	checkInterval := defaultIdleSessionCheckInterval
	idleTimeout := defaultIdleSessionTimeout
	minIdle := defaultMinIdleSession
	sessionAsConn := false
	skipTLS := false
	var tlsOpt *dialer.ExtraOption
	if f, ok := header.Feature1.(*Feature1); ok && f != nil {
		if f.IdleSessionCheckInterval > 0 {
			checkInterval = f.IdleSessionCheckInterval
		}
		if f.IdleSessionTimeout > 0 {
			idleTimeout = f.IdleSessionTimeout
		}
		// nil = not configured → default watermark. An explicit value of 0
		// (or negative, normalized to 0) disables the idle pool: sessions
		// close when they go idle and are never replenished.
		if f.MinIdleSession != nil {
			minIdle = *f.MinIdleSession
			if minIdle < 0 {
				minIdle = 0
			}
		}
		sessionAsConn = f.SessionAsConn
		tlsOpt = f.TlsOption
		skipTLS = f.SkipTLS
	}

	var (
		fragment transportTls.FragmentConfig
		utlsID   *utls.ClientHelloID
		echState *ech.State
		err      error
	)
	if !skipTLS {
		fragment, err = transportTls.ParseFragmentConfig(true, tlsOpt)
		if err != nil {
			return nil, err
		}
		if tlsOpt != nil {
			switch tlsOpt.TlsImplementation {
			case "", "tls":
			case "utls":
				utlsID, err = transportTls.NameToUtlsClientHelloID(tlsOpt.UtlsImitate)
				if err != nil {
					return nil, err
				}
			default:
				return nil, fmt.Errorf("unknown tls implementation: %v", tlsOpt.TlsImplementation)
			}
		}
		echState, err = ech.NewState(header.ECH)
		if err != nil {
			return nil, err
		}
	}

	// Heartbeat at a rate that ensures at least 2 probes within the idle
	// timeout window, clamped to [10s, 60s].
	heartbeatInterval := max(10*time.Second, min(60*time.Second, idleTimeout/3))

	var serverName string
	var insecureSkipVerify bool
	if header.TlsConfig != nil {
		serverName = header.TlsConfig.ServerName
		insecureSkipVerify = header.TlsConfig.InsecureSkipVerify
	}

	ctx, cancel := context.WithCancel(context.Background())

	tlsCfg := &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: insecureSkipVerify,
		// Only use X25519 for key exchange. The default includes
		// X25519MLKEM768 which triggers expensive ML-KEM-768
		// post-quantum key generation (~1184-byte key share and
		// heavy lattice-based computation). For anytls, TLS is an
		// obfuscation layer; security comes from the anytls key.
		CurvePreferences: []utls.CurveID{utls.X25519},
	}
	// Only attach a session cache for standard TLS mode; uTLS presets carry
	// static extensions that conflict with PSK resumption entries.
	if !skipTLS && utlsID == nil {
		tlsCfg.ClientSessionCache = utls.NewLRUClientSessionCache(32)
	}

	d := &Dialer{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: ParentDialer,
		},
		proxyAddress:             header.ProxyAddress,
		key:                      sum[:],
		ech:                      echState,
		skipTLS:                  skipTLS,
		utlsID:                   utlsID,
		fragment:                 fragment,
		tlsConfig:                tlsCfg,
		sessions:                 make(map[uint64]*session),
		idleSessions:             make(map[uint64]*session),
		idleSessionCheckInterval: checkInterval,
		idleSessionTimeout:       idleTimeout,
		minIdleSession:           minIdle,
		sessionAsConn:            sessionAsConn,
		heartbeatInterval:        heartbeatInterval,
		ctx:                      ctx,
		cancel:                   cancel,
	}

	go d.idleCleanupLoop()
	if d.heartbeatInterval > 0 {
		go d.heartbeatLoop()
	}

	return d, nil
}

func (d *Dialer) DialContext(ctx context.Context, network string, addr string) (net.Conn, error) {
	switch network {
	case "tcp":
		// Validate and encode target address once into a stack buffer before
		// checking out or dialing a session so a bad addr never leaks an idle
		// session and valid dials avoid duplicate parsing/heap allocations.
		var addrBuf [260]byte
		tgtAddr, err := socks.AppendParseAddr(addr, addrBuf[:0])
		if err != nil {
			return nil, err
		}
		s, err := d.getSession(ctx)
		if err != nil {
			return nil, err
		}
		if d.sessionAsConn {
			conn, err := s.newDirectConnAddr(tgtAddr)
			if err != nil {
				s.Close()
				return nil, err
			}
			return conn, nil
		}
		st, err := s.newStreamAddr(tgtAddr)
		if err != nil {
			s.Close()
			return nil, err
		}
		return st, nil
	case "udp":
		conn, err := d.ListenPacket(ctx, addr)
		if err != nil {
			return nil, err
		}
		return &netproxy.BindPacketConn{
			PacketConn: conn,
			Address:    netproxy.NewAddr(network, addr),
		}, nil
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func (d *Dialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	// Validate address before checking out a session so invalid inputs cannot
	// leak a pooled session or open an orphaned stream.
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, err
	}

	// UDP always runs on the classic stream path: packet streams rely on
	// the run() dispatch loop for fan-in. In session-as-conn mode the
	// pool sessions have no run loop, so UDP gets a dedicated stream-path
	// session, created lazily and shared by every packet conn (its streams
	// multiplex). It is closed with the dialer; a dead one is replaced on
	// the next call.
	if d.sessionAsConn {
		s, err := d.getStreamSession(ctx)
		if err != nil {
			return nil, err
		}
		return s.newPacketStreamAddrPort(ap)
	}
	s, err := d.getSession(ctx)
	if err != nil {
		return nil, err
	}
	ps, err := s.newPacketStreamAddrPort(ap)
	if err != nil {
		s.Close()
		return nil, err
	}
	return ps, nil
}

// getStreamSession returns the dialer's dedicated UDP session, creating it
// (with the run() dispatch loop) if none is alive. It never enters the idle
// pool — manageSession for this session must not return it to the pool, so
// its stream-close notifications are drained instead.
func (d *Dialer) getStreamSession(ctx context.Context) (*session, error) {
	d.udpMu.Lock()
	defer d.udpMu.Unlock()
	if d.udpSession != nil {
		if d.udpSession.Closed() || d.udpSession.writeBroken.Load() {
			d.udpSession.Close()
			d.udpSession = nil
		} else if err := d.udpSession.Probe(); err != nil {
			// Probe before reuse, mirroring the TCP idle pool: a silently dead
			// underlying connection (blackholed TCP — no FIN/RST yet) never sets
			// the local closed flag, so every UDP ListenPacket would otherwise
			// keep binding to the same dead session and QUIC/HTTP-3 traffic
			// would blackhole without a single error surfacing.
			d.udpSession.Close()
			d.udpSession = nil
		} else {
			return d.udpSession, nil
		}
	}
	s, err := d.createSessionWithRun(ctx)
	if err != nil {
		return nil, err
	}
	d.udpSession = s
	return s, nil
}

// pickIdleSession returns the idle session with the lowest dial latency from
// the pool, or nil if none are available. The caller owns the returned session
// and must either use it or call Close() on it.
func (d *Dialer) pickIdleSession() *session {
	d.mu.Lock()
	defer d.mu.Unlock()

	// First pass: sweep dead entries.
	for seq, s := range d.idleSessions {
		if s.closed.Load() {
			delete(d.idleSessions, seq)
		}
	}
	if len(d.idleSessions) == 0 {
		return nil
	}

	// Second pass: pick the session with the lowest dial latency.
	var best *session
	var bestSeq uint64
	for seq, s := range d.idleSessions {
		if best == nil || s.dialLatency < best.dialLatency {
			best = s
			bestSeq = seq
		}
	}
	delete(d.idleSessions, bestSeq)
	return best
}

func (d *Dialer) getSession(ctx context.Context) (*session, error) {
	// Try idle sessions first; probe each one for liveness before reusing. The
	// scan is bounded (every candidate leaves the pool) and each probe carries
	// its own deadline, but the caller's context is still checked per iteration
	// so a cancelled dial returns promptly instead of probing a stale pool.
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := d.pickIdleSession()
		if s == nil {
			break
		}
		// Health probe: a successful write confirms the connection is alive.
		// Probe carries its own deadline (overriding any lingering one), so
		// a failure — timeout or not — means the conn genuinely cannot take
		// writes. Drop it and try the next candidate.
		if err := s.Probe(); err != nil {
			s.Close()
			continue
		}
		// Pool just shrunk by one — check if we need to replenish.
		d.maybeReplenish()
		return s, nil
	}

	// No healthy idle session — trigger async replenishment and create
	// one synchronously.
	d.maybeReplenish()
	return d.createSession(ctx)
}

// createSession dials a new TCP+TLS connection to the proxy, performs the
// anytls key exchange, and starts the dispatch loop when not in
// session-as-conn mode.
func (d *Dialer) createSession(ctx context.Context) (*session, error) {
	s, err := d.dialNewSession(ctx)
	if err != nil {
		return nil, err
	}
	s.onIdle = d.returnSessionToPool
	if !d.sessionAsConn {
		go s.run()
	}
	return s, nil
}

// createSessionWithRun is createSession with the dispatch loop forced on,
// for the dedicated UDP session in session-as-conn mode. That session never
// returns to the idle pool (onIdle stays nil).
func (d *Dialer) createSessionWithRun(ctx context.Context) (*session, error) {
	s, err := d.dialNewSession(ctx)
	if err != nil {
		return nil, err
	}
	go s.run()
	return s, nil
}

// dialNewSession performs the TCP+TLS dial and the anytls key exchange.
func (d *Dialer) dialNewSession(ctx context.Context) (*session, error) {
	start := time.Now()
	type tlsCoalesce struct {
		tlsConn net.Conn
		co      *coalesce.Conn
	}
	var (
		tlsConn net.Conn
		co      *coalesce.Conn
	)
	if d.skipTLS {
		conn, err := d.ParentDialer.DialContext(ctx, "tcp", d.proxyAddress)
		if err != nil {
			return nil, err
		}
		co = coalesce.New(conn)
		tlsConn = co
	} else {
		res, err := ech.DialRetry(ctx, d.ech, d.tlsConfig.ServerName, func(ctx context.Context, echList []byte) (tlsCoalesce, error) {
			conn, err := d.ParentDialer.DialContext(ctx, "tcp", d.proxyAddress)
			if err != nil {
				return tlsCoalesce{}, err
			}
			// Keep FragmentConn below coalesce.Conn so ClientHello fragments are
			// never re-coalesced, while post-handshake AppData records still batch
			// into one socket write.
			co := coalesce.New(d.fragment.Wrap(conn))
			if d.utlsID != nil {
				cfg := d.tlsConfig.Clone()
				if len(echList) > 0 {
					ech.ApplyUTLS(cfg, echList)
				}
				uConn, err := transportTls.NewUClient(co, cfg, *d.utlsID)
				if err != nil {
					_ = co.Close()
					return tlsCoalesce{}, err
				}
				if err := uConn.HandshakeContext(ctx); err != nil {
					_ = uConn.Close()
					return tlsCoalesce{}, err
				}
				return tlsCoalesce{tlsConn: uConn, co: co}, nil
			}
			cfg := d.tlsConfig
			if len(echList) > 0 {
				cfg = cfg.Clone()
				cfg.ClientSessionCache = nil
				ech.ApplyUTLS(cfg, echList)
			}
			tlsConn := utls.Client(co, cfg)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = tlsConn.Close()
				return tlsCoalesce{}, err
			}
			return tlsCoalesce{tlsConn: tlsConn, co: co}, nil
		})
		if err != nil {
			return nil, err
		}
		tlsConn, co = res.tlsConn, res.co
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = tlsConn.SetWriteDeadline(dl)
	}
	var stopCancel func() bool
	if ctx.Done() != nil {
		stopCancel = context.AfterFunc(ctx, func() {
			_ = tlsConn.SetWriteDeadline(time.Now())
		})
	}
	buf := pool.GetBuffer(len(d.key) + 2)
	defer pool.PutBuffer(buf)
	copy(buf, d.key)
	binary.BigEndian.PutUint16(buf[len(d.key):], uint16(0))
	if _, err := tlsConn.Write(buf); err != nil {
		if stopCancel != nil {
			stopCancel()
		}
		_ = tlsConn.Close()
		return nil, err
	}
	// The auth write must leave before the session's first read: drain
	// explicitly rather than relying on the coalescer's read-flush hook.
	if err := co.Flush(); err != nil {
		if stopCancel != nil {
			stopCancel()
		}
		_ = tlsConn.Close()
		return nil, err
	}
	if stopCancel != nil {
		if !stopCancel() {
			_ = tlsConn.Close()
			return nil, ctx.Err()
		}
	}
	if _, ok := ctx.Deadline(); ok {
		_ = tlsConn.SetWriteDeadline(time.Time{})
	}

	seq := d.sessionCounter.Add(1)
	s := newSession(tlsConn, seq)
	s.flusher = co
	s.onClose = d.onSessionClose
	s.idleSince = time.Now()
	s.dialLatency = time.Since(start)
	// Report the new session's handshake time (TCP connect + TLS handshake +
	// the auth frame) for the daemon's realtime latency readout.
	protocol.ReportHandshake(d.proxyAddress, s.dialLatency)

	d.mu.Lock()
	if d.ctx.Err() != nil {
		d.mu.Unlock()
		_ = s.Close()
		return nil, net.ErrClosed
	}
	d.sessions[seq] = s
	d.mu.Unlock()

	return s, nil
}

func (d *Dialer) maxIdleSessionsLocked() int {
	if d.minIdleSession <= 0 {
		return 0
	}
	if d.maxIdleSession > 0 {
		return max(d.maxIdleSession, d.minIdleSession)
	}
	return d.minIdleSession * 2
}

// maybeReplenish triggers async session creation when the idle pool drops
// below half of minIdleSession. Only one replenisher runs at a time;
// subsequent calls while a replenisher is already running are no-ops.
func (d *Dialer) maybeReplenish() {
	d.mu.Lock()
	minIdle := d.minIdleSession
	idleCount := len(d.idleSessions)
	d.mu.Unlock()

	if minIdle <= 0 || idleCount >= minIdle/2 {
		return
	}
	if d.replenishing.CompareAndSwap(false, true) {
		go d.replenish()
	}
}

// replenish creates sessions in the background until the idle pool reaches
// minIdleSession, or until a connection fails. It stops early if the dialer
// has been disconnected.
func (d *Dialer) replenish() {
	defer d.replenishing.Store(false)

	for {
		if d.ctx.Err() != nil {
			return
		}

		d.mu.Lock()
		idleCount := len(d.idleSessions)
		minIdle := d.minIdleSession
		d.mu.Unlock()

		if minIdle <= 0 || idleCount >= minIdle {
			return
		}

		// Use a generous timeout bound to d.ctx so Disconnect() cancels in-flight
		// replenishment promptly instead of pinning d.replenishing.
		ctx, cancel := context.WithTimeout(d.ctx, 10*time.Second)
		s, err := d.createSession(ctx)
		cancel()
		if err != nil {
			return
		}

		closeSelf := false
		d.mu.Lock()
		// If the dialer was disconnected, the session closed/removed, or the
		// idle pool already hit its cap, close the extra session outside d.mu.
		if d.ctx.Err() != nil || s.closed.Load() {
			closeSelf = true
		} else if _, exists := d.sessions[s.seq]; !exists {
			closeSelf = true
		} else if maxIdle := d.maxIdleSessionsLocked(); maxIdle <= 0 || len(d.idleSessions) >= maxIdle {
			closeSelf = true
		} else {
			s.idleSince = time.Now()
			d.idleSessions[s.seq] = s
		}
		d.mu.Unlock()
		if closeSelf {
			_ = s.Close()
			if d.ctx.Err() != nil {
				return
			}
		}
	}
}

func (d *Dialer) onSessionClose(s *session) {
	d.mu.Lock()
	delete(d.idleSessions, s.seq)
	delete(d.sessions, s.seq)
	d.mu.Unlock()
}

// returnSessionToPool returns an idle session to d.idleSessions when its last
// stream closes, enforcing the idle pool cap (evicting the slowest idle session
// when full) so burst spikes do not retain excess TLS sessions and FDs.
func (d *Dialer) returnSessionToPool(s *session) {
	if s.closed.Load() || s.writeBroken.Load() {
		_ = s.Close()
		return
	}
	if s.ActiveStreams() > 0 {
		return
	}

	var closeSelf bool
	var evicted *session

	d.mu.Lock()
	if d.ctx.Err() != nil || s.closed.Load() || s.writeBroken.Load() {
		delete(d.idleSessions, s.seq)
		closeSelf = true
	} else if _, exists := d.sessions[s.seq]; !exists {
		delete(d.idleSessions, s.seq)
		closeSelf = true
	} else if s.ActiveStreams() > 0 {
		// Another stream opened concurrently; leave active.
	} else if maxIdle := d.maxIdleSessionsLocked(); maxIdle <= 0 {
		delete(d.idleSessions, s.seq)
		closeSelf = true
	} else if _, alreadyIdle := d.idleSessions[s.seq]; alreadyIdle {
		s.idleSince = time.Now()
	} else if len(d.idleSessions) >= maxIdle {
		var worst *session
		var worstSeq uint64
		for seq, cur := range d.idleSessions {
			if cur.closed.Load() {
				delete(d.idleSessions, seq)
				continue
			}
			if cur.ActiveStreams() > 0 {
				continue
			}
			if worst == nil || cur.dialLatency > worst.dialLatency {
				worst = cur
				worstSeq = seq
			}
		}
		if len(d.idleSessions) < maxIdle {
			s.idleSince = time.Now()
			d.idleSessions[s.seq] = s
		} else if worst != nil && s.dialLatency < worst.dialLatency {
			delete(d.idleSessions, worstSeq)
			evicted = worst
			s.idleSince = time.Now()
			d.idleSessions[s.seq] = s
		} else {
			closeSelf = true
		}
	} else {
		s.idleSince = time.Now()
		d.idleSessions[s.seq] = s
	}
	d.mu.Unlock()

	if closeSelf {
		_ = s.Close()
	}
	if evicted != nil {
		_ = evicted.Close()
	}
}

// heartbeatLoop runs a single periodic heartbeat ticker per Dialer, probing
// idle sessions without spawning one goroutine + ticker per session.
func (d *Dialer) heartbeatLoop() {
	ticker := time.NewTicker(d.heartbeatInterval)
	defer ticker.Stop()
	var snapshot []*session
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-ticker.C:
			d.mu.Lock()
			for _, s := range d.sessions {
				snapshot = append(snapshot, s)
			}
			d.mu.Unlock()
			for _, s := range snapshot {
				if d.ctx.Err() != nil {
					clear(snapshot)
					return
				}
				if s.Closed() {
					continue
				}
				if err := s.probeIfIdle(); err != nil {
					_ = s.Close()
				}
			}
			clear(snapshot)
			snapshot = snapshot[:0]
		}
	}
}

// idleCleanupLoop periodically scans the idle session pool and closes
// sessions that have been idle longer than idleSessionTimeout. It also
// enforces minIdleSession by closing the oldest idle sessions first.
func (d *Dialer) idleCleanupLoop() {
	ticker := time.NewTicker(d.idleSessionCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-ticker.C:
			d.cleanupIdleSessions()
		}
	}
}

func (d *Dialer) cleanupIdleSessions() {
	expireTime := time.Now().Add(-d.idleSessionTimeout)

	// Collect expired and non-expired sessions under the lock, then release it
	// before the slow work (sorting, closing) so a burst of closes doesn't
	// hold d.mu and starve manageSession / removeStream.
	d.mu.Lock()
	var expired []*session
	nonExpired := 0
	for seq, s := range d.idleSessions {
		if s.closed.Load() {
			delete(d.idleSessions, seq)
			continue
		}
		if s.ActiveStreams() > 0 {
			continue
		}
		if s.idleSince.Before(expireTime) {
			expired = append(expired, s)
		} else {
			nonExpired++
		}
	}
	d.mu.Unlock()

	if len(expired) == 0 {
		return
	}

	// Decide which expired sessions to keep (protect the lowest-latency ones)
	// when the pool would otherwise fall below minIdleSession.
	var toKeep []*session
	if d.minIdleSession > 0 && nonExpired < d.minIdleSession {
		slices.SortFunc(expired, func(a, b *session) int {
			if a.dialLatency < b.dialLatency {
				return -1
			}
			if a.dialLatency > b.dialLatency {
				return 1
			}
			return 0
		})
		n := min(d.minIdleSession-nonExpired, len(expired))
		toKeep = expired[:n]
		expired = expired[n:]
	}

	// Remove the closing sessions from the pool and refresh the kept ones'
	// idle timestamps under a brief lock. Re-verify each candidate is still in
	// idleSessions and idle so we never close a session checked out concurrently.
	var toClose []*session
	d.mu.Lock()
	for _, s := range expired {
		if cur, ok := d.idleSessions[s.seq]; ok && cur == s && s.ActiveStreams() == 0 {
			delete(d.idleSessions, s.seq)
			toClose = append(toClose, s)
		}
	}
	for _, s := range toKeep {
		if cur, ok := d.idleSessions[s.seq]; ok && cur == s {
			s.idleSince = time.Now() // protect the fastest
		}
	}
	d.mu.Unlock()

	// Close outside the lock.
	for _, s := range toClose {
		s.Close()
	}
}

// Disconnect shuts down the dialer: stops the cleanup loop, closes all
// idle sessions, and disconnects the parent.
func (d *Dialer) Disconnect() error {
	d.cancel()

	// Close every live session — idle AND active. Closing only idleSessions
	// leaked sessions that still had open streams when the dialer was removed
	// (e.g. via update-sub): AbortConns closes the streams, but the session's
	// idleSessions insertion happens on the manageSession goroutine, so it can
	// race with this loop.
	// Snapshot all live sessions under d.mu, then close outside the lock so
	// Disconnect can never invert locks against manageSession / removeStream.
	d.mu.Lock()
	toClose := make([]*session, 0, len(d.sessions))
	for seq, s := range d.sessions {
		toClose = append(toClose, s)
		delete(d.sessions, seq)
	}
	clear(d.idleSessions)
	d.mu.Unlock()

	d.udpMu.Lock()
	d.udpSession = nil
	d.udpMu.Unlock()

	for _, s := range toClose {
		s.Close()
	}

	return d.StatelessDialer.Disconnect()
}
