package xhttp

import (
	"io"
	"math"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// onlyRoundTripper prevents Close calls from closing a shared RoundTripper.
type onlyRoundTripper struct {
	http.RoundTripper
}

type closedRoundTripper struct{}

func (closedRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, net.ErrClosed
}

func closeTransport(rt http.RoundTripper) {
	if rt == nil {
		return
	}
	if _, shared := rt.(onlyRoundTripper); shared {
		return
	}
	if c, ok := rt.(io.Closer); ok {
		_ = c.Close()
		return
	}
	if c, ok := rt.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

type reuseEntry struct {
	mgr       *ReuseManager
	transport http.RoundTripper

	openUsage     int32
	leftRequests  int32
	reuseCount    int32
	maxReuseTimes int32 // -1 means unlimited; 0 means no reuse
	unreusableAt  time.Time
	closed        bool
}

func (e *reuseEntry) shouldCloseLocked(now time.Time) bool {
	return e.leftRequests <= 0 ||
		(e.maxReuseTimes >= 0 && e.reuseCount >= e.maxReuseTimes) ||
		(!e.unreusableAt.IsZero() && now.After(e.unreusableAt))
}

func (e *reuseEntry) release() {
	if e == nil || e.mgr == nil {
		return
	}
	m := e.mgr
	now := time.Now()
	var toClose http.RoundTripper
	m.mu.Lock()
	if e.openUsage > 0 {
		e.openUsage--
	}
	if !e.closed && e.openUsage == 0 && e.shouldCloseLocked(now) {
		e.closed = true
		toClose = e.transport
		m.removeClosedLocked(now)
	} else if !e.closed && e.openUsage == 0 && !e.unreusableAt.IsZero() {
		m.scheduleSweepLocked(now)
	}
	m.mu.Unlock()
	if toClose != nil {
		closeTransport(toClose)
	}
}

// ReuseTransport wraps a pooled reuseEntry and releases its usage slot on Close.
type ReuseTransport struct {
	entry   *reuseEntry
	removed atomic.Bool
}

func (rt *ReuseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return rt.entry.transport.RoundTrip(req)
}

func (rt *ReuseTransport) Close() error {
	if !rt.removed.CompareAndSwap(false, true) {
		return nil
	}
	rt.entry.release()
	return nil
}

var (
	_ http.RoundTripper = (*ReuseTransport)(nil)
	_ io.Closer         = (*ReuseTransport)(nil)
)

// ReuseManager implements XMUX connection pooling and rotation across HTTP
// transports.
type ReuseManager struct {
	maxConcurrency   int
	maxConnections   int
	cMaxReuseTimes   Range
	hMaxRequestTimes Range
	hMaxReusableSecs Range
	maker            TransportMaker

	mu         sync.Mutex
	closed     bool
	entries    []*reuseEntry
	sweepTimer *time.Timer
	sweepAt    time.Time
	sweepGen   uint64
}

// NewReuseManager constructs a ReuseManager from cfg and makeTransport.
// Returns (nil, nil) when cfg is nil.
func NewReuseManager(cfg *ReuseConfig, makeTransport TransportMaker) (*ReuseManager, error) {
	if cfg == nil {
		return nil, nil
	}
	maxConc, maxConn, err := cfg.ResolveManagerConfig()
	if err != nil {
		return nil, err
	}
	cMaxReuse, hMaxReq, hMaxSecs, err := cfg.ResolveEntryConfig()
	if err != nil {
		return nil, err
	}
	return &ReuseManager{
		maxConcurrency:   maxConc.Rand(),
		maxConnections:   maxConn.Rand(),
		cMaxReuseTimes:   cMaxReuse,
		hMaxRequestTimes: hMaxReq,
		hMaxReusableSecs: hMaxSecs,
		maker:            makeTransport,
	}, nil
}

func (m *ReuseManager) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	m.closed = true
	if m.sweepTimer != nil {
		m.sweepGen++
		m.sweepTimer.Stop()
		m.sweepTimer = nil
		m.sweepAt = time.Time{}
	}
	entries := m.entries
	m.entries = nil
	var toClose []http.RoundTripper
	for _, entry := range entries {
		if !entry.closed {
			entry.closed = true
			toClose = append(toClose, entry.transport)
		}
	}
	m.mu.Unlock()
	for _, rt := range toClose {
		closeTransport(rt)
	}
	return nil
}

func (m *ReuseManager) removeClosedLocked(now time.Time) {
	kept := m.entries[:0]
	for _, entry := range m.entries {
		if entry.closed {
			continue
		}
		kept = append(kept, entry)
	}
	clear(m.entries[len(kept):])
	m.entries = kept
	m.scheduleSweepLocked(now)
}

func (m *ReuseManager) cleanupLocked(now time.Time) []http.RoundTripper {
	var toClose []http.RoundTripper
	kept := m.entries[:0]
	for _, entry := range m.entries {
		if entry.closed {
			continue
		}
		if entry.openUsage == 0 && entry.shouldCloseLocked(now) {
			entry.closed = true
			toClose = append(toClose, entry.transport)
			continue
		}
		kept = append(kept, entry)
	}
	clear(m.entries[len(kept):])
	m.entries = kept
	m.scheduleSweepLocked(now)
	return toClose
}

func (m *ReuseManager) scheduleSweepLocked(now time.Time) {
	if m.closed {
		return
	}
	var earliest time.Time
	for _, entry := range m.entries {
		if entry.closed || entry.openUsage > 0 || entry.unreusableAt.IsZero() {
			continue
		}
		if earliest.IsZero() || entry.unreusableAt.Before(earliest) {
			earliest = entry.unreusableAt
		}
	}
	if earliest.IsZero() {
		if m.sweepTimer != nil {
			m.sweepGen++
			m.sweepTimer.Stop()
			m.sweepTimer = nil
			m.sweepAt = time.Time{}
		}
		return
	}
	if m.sweepTimer != nil && !m.sweepAt.IsZero() && !earliest.Before(m.sweepAt) {
		return
	}
	wait := time.Until(earliest)
	if wait <= 0 {
		wait = time.Millisecond
	}
	m.sweepAt = earliest
	m.sweepGen++
	gen := m.sweepGen
	if m.sweepTimer != nil {
		m.sweepTimer.Stop()
	}
	m.sweepTimer = time.AfterFunc(wait, func() {
		m.mu.Lock()
		if gen != m.sweepGen {
			m.mu.Unlock()
			return
		}
		m.sweepTimer = nil
		m.sweepAt = time.Time{}
		if m.closed {
			m.mu.Unlock()
			return
		}
		toClose := m.cleanupLocked(time.Now())
		m.mu.Unlock()
		for _, rt := range toClose {
			closeTransport(rt)
		}
	})
}

func (m *ReuseManager) pickLocked(now time.Time) *reuseEntry {
	var best *reuseEntry
	var bestUsage int32
	for _, entry := range m.entries {
		if entry.closed || entry.shouldCloseLocked(now) {
			continue
		}
		if m.maxConcurrency > 0 && int(entry.openUsage) >= m.maxConcurrency {
			continue
		}
		if best == nil || entry.openUsage < bestUsage {
			best = entry
			bestUsage = entry.openUsage
		}
	}
	return best
}

func (m *ReuseManager) shouldCreateLocked() bool {
	if len(m.entries) == 0 {
		return true
	}
	if m.maxConnections > 0 {
		return len(m.entries) < m.maxConnections
	}
	return false
}

func clampInt32(v int) int32 {
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	if v < 0 {
		return 0
	}
	return int32(v)
}

func (m *ReuseManager) newEntryLocked(rt http.RoundTripper, now time.Time) *reuseEntry {
	entry := &reuseEntry{
		mgr:           m,
		transport:     rt,
		maxReuseTimes: -1,
	}
	if m.hMaxRequestTimes.Max > 0 {
		entry.leftRequests = clampInt32(m.hMaxRequestTimes.Rand())
	} else {
		entry.leftRequests = math.MaxInt32
	}
	if m.hMaxReusableSecs.Max > 0 {
		secs := m.hMaxReusableSecs.Rand()
		const maxSecs = int64(math.MaxInt64 / time.Second)
		if int64(secs) > maxSecs {
			secs = int(maxSecs)
		}
		if secs > 0 {
			entry.unreusableAt = now.Add(time.Duration(secs) * time.Second)
		}
	}
	if m.cMaxReuseTimes.Max > 0 {
		entry.maxReuseTimes = clampInt32(m.cMaxReuseTimes.Rand())
	}
	m.entries = append(m.entries, entry)
	return entry
}

func (m *ReuseManager) GetTransport() http.RoundTripper {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return closedRoundTripper{}
	}
	now := time.Now()
	toClose := m.cleanupLocked(now)

	var entry *reuseEntry
	if !m.shouldCreateLocked() {
		entry = m.pickLocked(now)
	}
	reused := entry != nil
	if entry == nil {
		entry = m.newEntryLocked(m.maker(), now)
	}
	if reused {
		if entry.reuseCount < math.MaxInt32 {
			entry.reuseCount++
		}
	}
	entry.openUsage++
	if entry.leftRequests > 0 {
		entry.leftRequests--
	}
	m.mu.Unlock()
	for _, rt := range toClose {
		closeTransport(rt)
	}
	return &ReuseTransport{entry: entry}
}
