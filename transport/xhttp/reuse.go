package xhttp

import (
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// onlyRoundTripper prevents Close calls from closing a shared RoundTripper.
type onlyRoundTripper struct {
	http.RoundTripper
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
	transport http.RoundTripper

	openUsage     atomic.Int32
	leftRequests  atomic.Int32
	reuseCount    atomic.Int32
	maxReuseTimes int32
	unreusableAt  time.Time

	closed atomic.Bool
}

func (e *reuseEntry) isClosed() bool {
	return e.closed.Load()
}

func (e *reuseEntry) close() {
	if !e.closed.CompareAndSwap(false, true) {
		return
	}
	closeTransport(e.transport)
}

func (e *reuseEntry) release() {
	if e == nil {
		return
	}
	remaining := e.openUsage.Add(-1)
	if remaining < 0 {
		e.openUsage.Store(0)
		remaining = 0
	}
	if remaining == 0 {
		if e.leftRequests.Load() <= 0 ||
			(e.maxReuseTimes > 0 && e.reuseCount.Load() >= e.maxReuseTimes) ||
			(!e.unreusableAt.IsZero() && time.Now().After(e.unreusableAt)) {
			e.close()
		}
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

	mu      sync.Mutex
	entries []*reuseEntry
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
	entries := m.entries
	m.entries = nil
	m.mu.Unlock()
	for _, entry := range entries {
		entry.close()
	}
	return nil
}

func (m *ReuseManager) cleanupLocked(now time.Time) {
	kept := m.entries[:0]
	for _, entry := range m.entries {
		if entry.isClosed() {
			continue
		}
		if entry.openUsage.Load() == 0 {
			if entry.leftRequests.Load() <= 0 ||
				(entry.maxReuseTimes > 0 && entry.reuseCount.Load() >= entry.maxReuseTimes) ||
				(!entry.unreusableAt.IsZero() && now.After(entry.unreusableAt)) {
				entry.close()
				continue
			}
		}
		kept = append(kept, entry)
	}
	clear(m.entries[len(kept):])
	m.entries = kept
}

func (m *ReuseManager) pickLocked(now time.Time) *reuseEntry {
	var best *reuseEntry
	var bestUsage int32
	for _, entry := range m.entries {
		if entry.isClosed() || entry.leftRequests.Load() <= 0 {
			continue
		}
		if entry.maxReuseTimes > 0 && entry.reuseCount.Load() >= entry.maxReuseTimes {
			continue
		}
		if !entry.unreusableAt.IsZero() && now.After(entry.unreusableAt) {
			continue
		}
		usage := entry.openUsage.Load()
		if m.maxConcurrency > 0 && int(usage) >= m.maxConcurrency {
			continue
		}
		if best == nil || usage < bestUsage {
			best = entry
			bestUsage = usage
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

func (m *ReuseManager) newEntryLocked(rt http.RoundTripper, now time.Time) *reuseEntry {
	entry := &reuseEntry{transport: rt}
	if m.hMaxRequestTimes.Max > 0 {
		entry.leftRequests.Store(int32(m.hMaxRequestTimes.Rand()))
	} else {
		entry.leftRequests.Store(1<<30 - 1)
	}
	if m.hMaxReusableSecs.Max > 0 {
		entry.unreusableAt = now.Add(time.Duration(m.hMaxReusableSecs.Rand()) * time.Second)
	}
	if m.cMaxReuseTimes.Max > 0 {
		entry.maxReuseTimes = int32(m.cMaxReuseTimes.Rand())
	}
	m.entries = append(m.entries, entry)
	return entry
}

func (m *ReuseManager) GetTransport() http.RoundTripper {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()

	m.cleanupLocked(now)

	var entry *reuseEntry
	if !m.shouldCreateLocked() {
		entry = m.pickLocked(now)
	}
	reused := entry != nil
	if entry == nil {
		entry = m.newEntryLocked(m.maker(), now)
	}
	if reused {
		entry.reuseCount.Add(1)
	}
	entry.openUsage.Add(1)
	if entry.leftRequests.Add(-1) < 0 {
		entry.leftRequests.Store(0)
	}
	return &ReuseTransport{entry: entry}
}
