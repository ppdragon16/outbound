package smux

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/netproxy"
)

const (
	// defaultMaxDialing bounds concurrent in-flight dials when MaxDialing is 0.
	defaultMaxDialing = 4
	// spareDialTimeout bounds a background spare dial so replenish never hangs.
	spareDialTimeout = 10 * time.Second
)

// pooledSession pairs a mux session with the dialer's pool bookkeeping.
// reserved counts streams handed out by getSession but not yet opened via
// OpenStream — it closes the race where a burst of concurrent DialContext calls
// all see NumStreams() below Concurrency before any of them opens a stream,
// piling far more than Concurrency streams onto one session. spare marks an idle
// session the dialer keeps warm for the next connection.
type pooledSession struct {
	muxSession
	reserved int
	spare    bool
	idleGen  uint64
}

type Smux struct {
	Dialer netproxy.Dialer

	// Protocol selects "smux" (default), "yamux", or "h2mux".
	Protocol string

	// Padding enables sing-mux Version1 padding over the first 16 records.
	Padding bool

	// Brutal configures optional Linux TCP Brutal bandwidth exchange.
	Brutal BrutalConfig

	// Concurrency is the max number of streams per session. 0 means unlimited.
	Concurrency int

	// IdleTimeout is the duration a session stays alive after its last stream
	// closes. 0 means sessions live forever.
	IdleTimeout time.Duration

	// MinSpare is the target number of idle (0-stream) sessions kept warm in
	// the background, so a burst of new connections can grab a session without
	// waiting for a dial. 0 disables pre-warming.
	MinSpare int

	// MaxDialing bounds the number of concurrent in-flight dials. 0 uses a
	// sensible default. Concurrent dials let a connection burst spin up several
	// sessions in parallel instead of serially.
	MaxDialing int

	// lifecycleMu serializes Connect and Disconnect (including parent Dialer
	// transitions) so concurrent calls cannot invert parent/local state.
	lifecycleMu sync.Mutex

	mu       sync.Mutex
	sessions []*pooledSession

	dialing int
	// dialCond broadcasts "a dial slot freed" to every goroutine waiting in
	// getSession. sync.Cond.Broadcast wakes the whole waiting set without
	// allocating a fresh channel on every dial completion.
	dialCond *sync.Cond
	// closed is set once by Disconnect. It makes in-flight dials, the replenisher,
	// and getSession callers drop their work instead of re-populating the pool
	// after shutdown.
	closed       atomic.Bool
	epoch        uint64
	replenishing atomic.Bool

	// ctx/cancel bound background replenish dials to the dialer's lifetime;
	// guarded by s.mu.
	ctx    context.Context
	cancel context.CancelFunc

	// idleTimers maps idle pooledSessions to their reclamation timer.
	// Guarded by its own leaf mutex idleTimerMu (never acquires s.mu or
	// session.streamLock while held) because onIdle calls cancelIdleTimer
	// while holding session.streamLock.
	idleTimerMu sync.Mutex
	idleTimers  map[*pooledSession]*time.Timer
}

// dialerContextLocked returns a context canceled by Disconnect. Caller holds s.mu.
func (s *Smux) dialerContextLocked() context.Context {
	if s.ctx == nil {
		s.ctx, s.cancel = context.WithCancel(context.Background())
	}
	return s.ctx
}

func (s *Smux) Connect() (err error) {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if s.Dialer != nil {
		if err = s.Dialer.Connect(); err != nil {
			return err
		}
	}
	s.mu.Lock()
	if s.cancel != nil {
		s.cancel()
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.epoch++
	s.closed.Store(false)
	s.mu.Unlock()
	// Pre-warm spare sessions in the background.
	s.maybeReplenish()
	return nil
}

func (s *Smux) Disconnect() error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	s.mu.Lock()
	s.epoch++
	s.closed.Store(true)
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
		s.ctx = nil
	}
	s.idleTimerMu.Lock()
	for ps, timer := range s.idleTimers {
		timer.Stop()
		delete(s.idleTimers, ps)
	}
	s.idleTimerMu.Unlock()
	sessions := s.sessions
	s.sessions = nil
	// Wake any waiter parked in getSession so it observes closed and returns.
	if s.dialCond != nil {
		s.dialCond.Broadcast()
	}
	s.mu.Unlock()
	for _, ps := range sessions {
		ps.Close()
	}
	if s.Dialer != nil {
		return s.Dialer.Disconnect()
	}
	return nil
}

func (s *Smux) Alive() bool {
	return !s.closed.Load() && s.Dialer != nil && s.Dialer.Alive()
}

func (s *Smux) maxDialing() int {
	// Keep Brutal sessions serialized on one underlying TCP connection so
	// concurrent cold-pool dials never open multiple competing Brutal flows.
	if s.Brutal.Enabled {
		return 1
	}
	if s.MaxDialing > 0 {
		return s.MaxDialing
	}
	return defaultMaxDialing
}

// getSession returns an available session from the pool, or creates a new one.
// It never holds s.mu while dialing, so a connection burst can establish
// several sessions in parallel (bounded by maxDialing) instead of serially
// behind a single slow handshake.
func (s *Smux) getSession(ctx context.Context) (*pooledSession, error) {
	for {
		// netproxy.Dialer's contract: "Must return while the context is
		// cancelled. Otherwise, everything will be blocked." An unreachable
		// node makes every dialSession fail, so the retry below must observe
		// the context instead of looping forever.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s.mu.Lock()
		if s.closed.Load() {
			s.mu.Unlock()
			return nil, net.ErrClosed
		}
		if s.dialCond == nil {
			s.dialCond = sync.NewCond(&s.mu)
		}
		// Prune dead/full sessions and find the first usable one in a single
		// pass. Assign the pruned slice only after the full scan — assigning it
		// mid-loop would drop the not-yet-scanned live sessions.
		var chosen *pooledSession
		var toClose []*pooledSession
		alive := s.sessions[:0]
		for _, ps := range s.sessions {
			if ps.IsClosed() || ps.IsStreamIDFull() {
				s.cancelIdleTimer(ps)
				if !ps.IsClosed() && ps.NumStreams() == 0 && ps.reserved == 0 {
					toClose = append(toClose, ps)
				}
				continue
			}
			alive = append(alive, ps)
			if chosen == nil && s.canPickSessionLocked(ps) {
				chosen = ps
			}
		}
		clear(s.sessions[len(alive):])
		s.sessions = alive
		if chosen != nil {
			chosen.spare = false
			chosen.reserved++
			chosen.idleGen++
			s.mu.Unlock()
			for _, ps := range toClose {
				_ = ps.Close()
			}
			s.maybeReplenish()
			return chosen, nil
		}

		// No reusable session — dial a new one outside s.mu.
		if s.dialing < s.maxDialing() {
			s.dialing++
			epoch := s.epoch
			s.mu.Unlock()
			for _, ps := range toClose {
				_ = ps.Close()
			}

			ps, err := s.dialSession(ctx)

			s.mu.Lock()
			s.dialing--
			if err == nil {
				if s.closed.Load() || s.epoch != epoch {
					// Dialer closed or reconnected during the dial — drop the stale session.
					s.mu.Unlock()
					ps.Close()
					return nil, net.ErrClosed
				}
				// Reserve and register atomically so a concurrent fast path
				// can't pick this session before its reservation is visible.
				ps.reserved++
				s.sessions = append(s.sessions, ps)
				s.dialCond.Broadcast()
				s.mu.Unlock()
				s.maybeReplenish()
				return ps, nil
			}
			// Dial failed: check once whether another concurrent dial left a
			// usable session before returning err (avoids 100% CPU spin on an
			// unreachable node). Do not return a pooled session if the dialer
			// has closed or the caller's context is already cancelled/expired.
			if !s.closed.Load() && ctx.Err() == nil {
				var fallback *pooledSession
				for _, existing := range s.sessions {
					if existing.IsClosed() || existing.IsStreamIDFull() {
						continue
					}
					if s.canPickSessionLocked(existing) {
						fallback = existing
						break
					}
				}
				if fallback != nil {
					fallback.spare = false
					fallback.reserved++
					fallback.idleGen++
					s.dialCond.Broadcast()
					s.mu.Unlock()
					s.maybeReplenish()
					return fallback, nil
				}
			}
			s.dialCond.Broadcast()
			s.mu.Unlock()
			return nil, err
		}

		// Dial concurrency exhausted — wait for a dial to free a slot. The wait
		// happens under s.mu (dialCond.Wait releases it while blocked and
		// re-acquires it on wake), so the slot check and the wait are atomic.
		if len(toClose) > 0 {
			s.mu.Unlock()
			for _, ps := range toClose {
				_ = ps.Close()
			}
			continue
		}
		if ctx.Err() != nil {
			s.mu.Unlock()
			return nil, ctx.Err()
		}
		// Cond.Wait only wakes on Broadcast, so a cancelled context must
		// broadcast for us: without this a waiter parked behind a hung
		// handshake could never be released. The callback cannot run while we
		// hold s.mu, which is why re-checking ctx.Err() before Wait() closes
		// the "already cancelled" race without a missed wakeup.
		stopWake := context.AfterFunc(ctx, func() {
			s.mu.Lock()
			s.dialCond.Broadcast()
			s.mu.Unlock()
		})
		if ctx.Err() != nil {
			stopWake()
			s.mu.Unlock()
			return nil, ctx.Err()
		}
		s.dialCond.Wait()
		s.mu.Unlock()
		stopWake()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
}

// dialSession dials a fresh underlying connection, performs the sing-mux
// handshake, and returns the wrapped session WITHOUT registering it in the
// pool. The caller registers it atomically with its reservation (getSession)
// or as a spare (replenish), so a session is never visible to a concurrent
// fast path before its reserved count is set.
func (s *Smux) dialSession(ctx context.Context) (*pooledSession, error) {
	proto, err := ParseProtocol(s.Protocol)
	if err != nil {
		return nil, err
	}
	if s.Dialer == nil {
		return nil, net.ErrClosed
	}
	dialCtx, cancel := netproxy.NewDialTimeoutContextFrom(ctx)
	defer cancel()
	conn, err := s.Dialer.DialContext(dialCtx, "tcp", muxDestination)
	if err != nil {
		return nil, err
	}

	req := encodeMuxRequest(proto, s.Padding)
	stop := context.AfterFunc(dialCtx, func() {
		_ = conn.SetDeadline(time.Unix(1, 0))
		_ = conn.Close()
	})
	_, err = iout.WriteFull(conn, req)
	if err != nil {
		if !stop() {
			if ctxErr := dialCtx.Err(); ctxErr != nil {
				return nil, ctxErr
			}
		}
		_ = conn.Close()
		return nil, err
	}

	rawConn := conn
	if s.Padding {
		conn = newPaddingConn(conn)
	}
	session, err := newClientSession(conn, proto)
	if !stop() {
		if session != nil {
			_ = session.Close()
		}
		_ = conn.Close()
		if ctxErr := dialCtx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if err != nil {
			return nil, err
		}
		return nil, net.ErrClosed
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	if s.Brutal.Enabled {
		if err := s.brutalExchange(dialCtx, rawConn, session); err != nil {
			_ = session.Close()
			_ = conn.Close()
			return nil, fmt.Errorf("smux brutal exchange: %w", err)
		}
	}

	ps := &pooledSession{muxSession: session}
	ps.SetOnIdle(s.onIdle(ps))
	return ps, nil
}

func (s *Smux) brutalExchange(ctx context.Context, rawConn net.Conn, session muxSession) error {
	stream, err := session.OpenStream()
	if err != nil {
		return err
	}
	c := &Conn{Conn: stream, addr: BrutalExchangeDomain + ":0"}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() {
		_ = c.SetDeadline(time.Now())
		_ = c.Close()
	})
	defer stop()
	defer func() { _ = c.Close() }()
	if err := writeBrutalRequest(c, s.Brutal.ReceiveBPS); err != nil {
		return err
	}
	serverReceiveBPS, err := readBrutalResponse(c)
	if err != nil {
		return err
	}
	if serverReceiveBPS == 0 {
		return fmt.Errorf("smux brutal: server returned zero receive bandwidth")
	}
	sendBPS := s.Brutal.SendBPS
	if serverReceiveBPS < sendBPS {
		sendBPS = serverReceiveBPS
	}
	if sendBPS < BrutalMinSpeedBPS {
		sendBPS = BrutalMinSpeedBPS
	}
	// Tolerate missing client-side tcp-brutal kernel module (matches sing-mux).
	_ = SetBrutalOptions(rawConn, sendBPS)
	return nil
}

// onIdle returns the OnIdle callback for a session. The smux core invokes
// OnIdle while holding the session's streamLock, so the pool work is offloaded
// to a goroutine: getSession holds s.mu while calling NumStreams (which takes
// streamLock), and touching s.mu here would invert that lock order and deadlock.
func (s *Smux) onIdle(ps *pooledSession) func() {
	return func() {
		s.cancelIdleTimer(ps)
		go s.handleIdle(ps)
	}
}

// handleIdle recycles a session that just became idle: it becomes a spare if the
// spare pool has room, otherwise IdleTimeout reclaims it.
func (s *Smux) handleIdle(ps *pooledSession) {
	s.mu.Lock()
	if ps.IsClosed() || ps.NumStreams() > 0 || ps.reserved > 0 {
		// Re-used, closed, or reserved for an in-flight OpenStream before we got
		// here — it is not actually idle yet.
		s.mu.Unlock()
		return
	}
	if s.findSession(ps) < 0 || ps.IsStreamIDFull() {
		// Taken out of the pool earlier (an OpenStream error, or pruned by the
		// getSession scan) or its stream IDs are exhausted. Residual streams are
		// now gone, so remove and close it instead of recycling it.
		s.removeSessionLocked(ps)
		s.mu.Unlock()
		ps.Close()
		return
	}
	if s.MinSpare > 0 && s.countSpareLocked() < s.MinSpare {
		ps.spare = true
		ps.idleGen++
		s.mu.Unlock()
		return
	}

	// Spare pool full or pre-warming disabled: let IdleTimeout reclaim it.
	// Arm and store the timer under idleTimerMu (leaf lock) so it cannot race
	// with cancelIdleTimer or Disconnect and never inverts streamLock <-> s.mu.
	if s.IdleTimeout > 0 && !s.closed.Load() {
		ps.idleGen++
		gen := ps.idleGen
		s.idleTimerMu.Lock()
		if !s.closed.Load() {
			if prev, ok := s.idleTimers[ps]; ok {
				prev.Stop()
			}
			if s.idleTimers == nil {
				s.idleTimers = make(map[*pooledSession]*time.Timer)
			}
			var timer *time.Timer
			timer = time.AfterFunc(s.IdleTimeout, func() {
				s.idleTimerMu.Lock()
				if cur, ok := s.idleTimers[ps]; ok && cur == timer {
					delete(s.idleTimers, ps)
				}
				s.idleTimerMu.Unlock()
				s.mu.Lock()
				if ps.idleGen != gen || ps.spare || ps.IsClosed() || ps.NumStreams() > 0 || ps.reserved > 0 {
					// Reused, promoted to spare, closed, or reserved.
					s.mu.Unlock()
					return
				}
				s.removeSessionLocked(ps)
				s.mu.Unlock()
				ps.Close()
			})
			s.idleTimers[ps] = timer
		}
		s.idleTimerMu.Unlock()
	}
	s.mu.Unlock()
}

// countSpareLocked returns the number of live spare sessions. Caller must hold
// s.mu.
func (s *Smux) countSpareLocked() int {
	n := 0
	for _, ps := range s.sessions {
		if ps.spare && !ps.IsClosed() && !ps.IsStreamIDFull() {
			n++
		}
	}
	return n
}

// findSession returns the index of ps in sessions, or -1 if absent. Caller must
// hold s.mu. sessions is small, so the linear scan is cheap and it reads the
// authoritative membership directly instead of maintaining a separate flag.
func (s *Smux) findSession(ps *pooledSession) int {
	for i, se := range s.sessions {
		if se == ps {
			return i
		}
	}
	return -1
}

// maybeReplenish spawns a background replenish loop when the spare pool is below
// target. It is single-flighted so concurrent callers share one replenisher.
func (s *Smux) maybeReplenish() {
	if s.MinSpare <= 0 || s.Brutal.Enabled {
		return
	}
	s.mu.Lock()
	need := !s.closed.Load() && s.countSpareLocked() < s.MinSpare
	s.mu.Unlock()
	if need && s.replenishing.CompareAndSwap(false, true) {
		go s.replenish()
	}
}

// replenish dials spare sessions in the background until the spare pool reaches
// MinSpare, or a dial fails. It stops early if the pool fills up concurrently.
func (s *Smux) replenish() {
	defer s.replenishing.Store(false)
	for {
		if s.closed.Load() || s.Brutal.Enabled {
			return
		}
		s.mu.Lock()
		if s.closed.Load() || s.countSpareLocked() >= s.MinSpare {
			s.mu.Unlock()
			return
		}
		epoch := s.epoch
		parentCtx := s.dialerContextLocked()
		s.mu.Unlock()

		ctx, cancel := context.WithTimeout(parentCtx, spareDialTimeout)
		ps, err := s.dialSession(ctx)
		cancel()
		if err != nil {
			return
		}

		s.mu.Lock()
		if s.closed.Load() || s.epoch != epoch {
			// Dialer closed or reconnected during the dial — drop the stale session.
			s.mu.Unlock()
			ps.Close()
			return
		}
		if s.countSpareLocked() < s.MinSpare {
			ps.spare = true
			s.sessions = append(s.sessions, ps)
			if s.dialCond != nil {
				s.dialCond.Broadcast()
			}
			s.mu.Unlock()
		} else {
			// Pool filled while we were dialing — drop the redundant session.
			s.mu.Unlock()
			ps.Close()
			return
		}
	}
}

// releaseReservation decrements the reserved-stream count for a session after
// OpenStream succeeds, so the reservation tracked in getSession is retired and
// the opened stream is now reflected in NumStreams.
func (s *Smux) canPickSessionLocked(ps *pooledSession) bool {
	if !(s.Brutal.Enabled || s.Concurrency <= 0 || ps.NumStreams()+ps.reserved < s.Concurrency) {
		return false
	}
	if h2, ok := ps.muxSession.(*h2MuxClientSession); ok && !h2.CanAcceptStream() {
		return false
	}
	return true
}

func (s *Smux) releaseReservation(ps *pooledSession) {
	s.mu.Lock()
	if ps.reserved > 0 {
		ps.reserved--
	}
	// If OnIdle already ran while reserved>0, re-trigger handleIdle so evicted
	// or idle sessions are never stranded without closing or arming IdleTimeout.
	idle := ps.reserved == 0 && ps.NumStreams() == 0 && !ps.IsClosed()
	s.mu.Unlock()
	if idle {
		go s.handleIdle(ps)
	}
}

// removeSessionLocked removes a session from the pool. Caller must hold s.mu.
func (s *Smux) removeSessionLocked(ps *pooledSession) {
	if i := s.findSession(ps); i >= 0 {
		last := len(s.sessions) - 1
		copy(s.sessions[i:], s.sessions[i+1:])
		s.sessions[last] = nil
		s.sessions = s.sessions[:last]
	}
}

// failOpenStream handles a failed OpenStream: the session leaves the pool and
// its reservation is retired. Retiring the reservation matters — handleIdle
// skips sessions with reserved>0 forever, so leaking it would keep the removed
// session (conn + recvLoop/keepalive goroutines) alive indefinitely.
// A session that never registered a stream (e.g. the SYN write timed out while
// the link stayed up) never triggers OnIdle, so nothing else would close it —
// do it here when it is demonstrably empty.
func (s *Smux) failOpenStream(ps *pooledSession) {
	s.mu.Lock()
	s.removeSessionLocked(ps)
	if ps.reserved > 0 {
		ps.reserved--
	}
	shouldClose := ps.reserved == 0 && ps.NumStreams() == 0
	s.mu.Unlock()
	if shouldClose {
		ps.Close()
	}
}

// cancelIdleTimer stops the pending idle timeout for a session, if any.
func (s *Smux) cancelIdleTimer(ps *pooledSession) {
	s.idleTimerMu.Lock()
	if timer, ok := s.idleTimers[ps]; ok {
		timer.Stop()
		delete(s.idleTimers, ps)
	}
	s.idleTimerMu.Unlock()
}

func (s *Smux) openStream(ctx context.Context) (net.Conn, error) {
	ps, err := s.getSession(ctx)
	if err != nil {
		return nil, err
	}
	s.cancelIdleTimer(ps)
	stream, err := ps.OpenStream()
	if err != nil {
		s.failOpenStream(ps)
		return nil, err
	}
	s.releaseReservation(ps)
	return stream, nil
}

func (s *Smux) DialContext(ctx context.Context, network, addr string) (c net.Conn, err error) {
	switch network {
	case "tcp":
		stream, err := s.openStream(ctx)
		if err != nil {
			return nil, err
		}
		return &Conn{Conn: stream, addr: addr}, nil
	case "udp":
		conn, err := s.ListenPacket(ctx, addr)
		if err != nil {
			return nil, err
		}
		return &netproxy.BindPacketConn{
			PacketConn: conn,
			Address:    netproxy.NewAddr("udp", addr),
		}, nil
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func (s *Smux) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	stream, err := s.openStream(ctx)
	if err != nil {
		return nil, err
	}
	return &UDPConn{Conn: Conn{Conn: stream, addr: addr, udp: true, packetAddr: true}}, nil
}
