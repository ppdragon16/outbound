package anytls

import (
	"context"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewSessionSingleAllocAndLazyStreams(t *testing.T) {
	conn := nopConn{}
	s := newSession(conn, 1)
	if s.streams != nil {
		t.Fatalf("expected newSession().streams to be nil (lazy), got len=%d", len(s.streams))
	}
	if s.GetPadding() == nil {
		t.Fatal("expected default padding factory to be initialized")
	}
	allocs := testing.AllocsPerRun(100, func() {
		_ = newSession(conn, 1)
	})
	if allocs != 1 {
		t.Fatalf("newSession allocs = %.2f, want 1", allocs)
	}
}

func TestIdlePoolCapAndLatencyEviction(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &Dialer{
		sessions:                 make(map[uint64]*session),
		idleSessions:             make(map[uint64]*session),
		idleSessionCheckInterval: time.Hour,
		idleSessionTimeout:       time.Hour,
		minIdleSession:           2, // maxIdle = 4
		ctx:                      ctx,
		cancel:                   cancel,
	}

	const total = 20
	sessions := make([]*session, total)
	for i := range total {
		seq := uint64(i + 1)
		s := newSession(nopConn{}, seq)
		s.onIdle = d.returnSessionToPool
		s.onClose = d.onSessionClose
		// Mix fast and slow latencies so eviction must compare dialLatency.
		s.dialLatency = time.Duration((total-i)*10) * time.Millisecond
		sessions[i] = s
		d.mu.Lock()
		d.sessions[seq] = s
		d.mu.Unlock()
	}

	for _, s := range sessions {
		d.returnSessionToPool(s)
	}

	d.mu.Lock()
	idleLen := len(d.idleSessions)
	totalLen := len(d.sessions)
	kept := make(map[uint64]bool, idleLen)
	for seq := range d.idleSessions {
		kept[seq] = true
	}
	d.mu.Unlock()

	if idleLen != 4 || totalLen != 4 {
		t.Fatalf("after cap: idle=%d sessions=%d, want 4/4", idleLen, totalLen)
	}
	// Fastest 4 are indices 16..19 (seq 17..20, latencies 40ms..10ms).
	for i, s := range sessions {
		wantKept := i >= total-4
		if kept[s.seq] != wantKept {
			t.Fatalf("session seq=%d (latency=%v): kept=%v, want %v", s.seq, s.dialLatency, kept[s.seq], wantKept)
		}
		if s.Closed() == wantKept {
			t.Fatalf("session seq=%d: Closed()=%v, want %v", s.seq, s.Closed(), !wantKept)
		}
	}
}

func TestBurstConcurrentNoSessionGoroutineExplosion(t *testing.T) {
	ts := newTestServer(t)
	d := newSessionAsConnDialer(t, ts.ln.Addr().String())
	dd := d.(*Dialer)
	dd.mu.Lock()
	dd.minIdleSession = 2 // maxIdle = 4
	dd.mu.Unlock()

	// Drain accepted server connections so none block.
	stopSrv := make(chan struct{})
	defer close(stopSrv)
	go func() {
		for {
			select {
			case <-stopSrv:
				return
			case tc := <-ts.accept:
				go func(c net.Conn) {
					defer c.Close()
					_, _ = io.Copy(io.Discard, c)
				}(tc)
			}
		}
	}()

	const n = 20
	conns := make([]net.Conn, n)
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			conns[idx], errs[idx] = d.DialContext(context.Background(), "tcp", "example.com:443")
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
	}

	gBeforeClose := runtime.NumGoroutine()
	for _, c := range conns {
		if err := c.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
	}

	dd.mu.Lock()
	idle := len(dd.idleSessions)
	total := len(dd.sessions)
	maxIdle := dd.maxIdleSessionsLocked()
	dd.mu.Unlock()

	if idle > maxIdle {
		t.Fatalf("idle=%d exceeds maxIdle=%d", idle, maxIdle)
	}
	if total != idle {
		t.Fatalf("sessions=%d != idle=%d after closing all burst conns", total, idle)
	}
	t.Logf("burst n=%d: maxIdle=%d idle=%d sessions=%d goroutines(active)=%d goroutines(after)=%d",
		n, maxIdle, idle, total, gBeforeClose, runtime.NumGoroutine())
}

type probeTrackConn struct {
	nopConn
	writes atomic.Int32
	fail   atomic.Bool
	closed atomic.Bool
}

func (c *probeTrackConn) Write(p []byte) (int, error) {
	if c.fail.Load() {
		return 0, io.ErrClosedPipe
	}
	c.writes.Add(1)
	return len(p), nil
}

func (c *probeTrackConn) Close() error {
	c.closed.Store(true)
	return nil
}

func TestUnifiedHeartbeatLoopProbesAndClosesDead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &Dialer{
		sessions:          make(map[uint64]*session),
		idleSessions:      make(map[uint64]*session),
		heartbeatInterval: 20 * time.Millisecond,
		ctx:               ctx,
		cancel:            cancel,
	}

	liveConn := &probeTrackConn{}
	live := newSession(liveConn, 1)
	live.sendPadding = false
	live.onClose = d.onSessionClose

	busyConn := &probeTrackConn{}
	busy := newSession(busyConn, 2)
	busy.sendPadding = false
	busy.onClose = d.onSessionClose
	busy.connLock.Lock() // simulate active writer holding connLock
	defer busy.connLock.Unlock()

	deadConn := &probeTrackConn{}
	deadConn.fail.Store(true)
	dead := newSession(deadConn, 3)
	dead.sendPadding = false
	dead.onClose = d.onSessionClose

	d.mu.Lock()
	d.sessions[1] = live
	d.sessions[2] = busy
	d.sessions[3] = dead
	d.mu.Unlock()

	go d.heartbeatLoop()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if liveConn.writes.Load() >= 1 && dead.Closed() {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if liveConn.writes.Load() < 1 {
		t.Fatalf("live session was not probed by heartbeatLoop (writes=%d)", liveConn.writes.Load())
	}
	if busyConn.writes.Load() != 0 {
		t.Fatalf("busy session should have been skipped via TryLock, got writes=%d", busyConn.writes.Load())
	}
	if !dead.Closed() || !deadConn.closed.Load() {
		t.Fatal("dead session was not closed after failed heartbeat probe")
	}
	d.mu.Lock()
	_, deadStillPresent := d.sessions[3]
	d.mu.Unlock()
	if deadStillPresent {
		t.Fatal("dead session still present in d.sessions")
	}
}
