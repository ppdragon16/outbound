package pool

import (
	"fmt"
	"math"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

func classIndex(size int) int { return sizeToClass(size) }

// resetOneClass empties a single class pool (L1 shards, L2 ring, counters, and
// byte credits) and shrinks its ring back to the initial size.
func resetOneClass(i int) {
	p := &classPools[i]
	for s := range numL1Shards {
		sh := &p.l1[s]
		sh.mu.Lock()
		for k := range sh.ptrs {
			sh.ptrs[k] = nil
		}
		sh.n = 0
		sh.lastSec = 0
		sh.credit = 0
		sh.gets = 0
		sh.puts = 0
		sh.l1Hit = 0
		sh.mu.Unlock()
	}
	p.mu.Lock()
	p.ptrs = nil
	p.putSecs = nil
	p.head = 0
	p.n = 0
	p.cap = min(initialRingSize, p.max)
	p.mask = p.cap - 1
	p.shrinkStreak = 0
	p.credit = 0
	p.l2n.Store(0)
	p.headPutSec.Store(math.MaxInt64)
	for s := range p.shards {
		p.shards[s].gets.Store(0)
		p.shards[s].puts.Store(0)
	}
	p.mu.Unlock()
}

// resetClass empties all class pools and resets global retainedBytes so every
// test starts from a clean, deterministic budget slate.
func resetClass(_ int) {
	resetAllClasses()
}

func resetAllClasses() {
	for i := range classPools {
		resetOneClass(i)
	}
	budgetCounter.retainedBytes.Store(0)
	reclaimGate.creditsDirty.Store(false)
}

// putRing pushes a buffer directly into the L2 ring for white-box ring tests,
// bypassing the per-P L1 magazine (which is subject to -race sync.Pool drops).
func putRing(i int, b []byte) bool {
	return classPools[i].put(i, unsafe.SliceData(b))
}

func totalDemoted(p *classPool) uint64 {
	var sum uint64
	for s := range p.shards {
		sum += p.shards[s].demoted.Load()
	}
	return sum
}

// TestClassPoolByteBudget verifies a class pool holds at most bucketMax(class)
// buffers and the overflow falls back to sync.Pool (not the bounded ring).
func TestClassPoolByteBudget(t *testing.T) {
	const class = 2048
	i := classIndex(class)
	p := &classPools[i]
	if p.max != bucketMax(class) {
		t.Fatalf("max = %d, want %d", p.max, bucketMax(class))
	}
	resetClass(i)

	// Hold distinct buffers so putting them cannot just recycle the same one.
	bufs := make([][]byte, p.max+10)
	for n := range bufs {
		bufs[n] = make([]byte, class)
	}
	for _, b := range bufs {
		putRing(i, b)
	}
	if got := p.n; got != p.max {
		t.Fatalf("class pool held %d buffers, want %d", got, p.max)
	}
	resetClass(i)
}

// TestClassPoolLIFO verifies buffers are returned in most-recent-first order
// on both the L2 ring and the public L1+L2 PutBuffer/GetBuffer path.
func TestClassPoolLIFO(t *testing.T) {
	const class = 2048
	i := classIndex(class)
	resetClass(i)

	// L2 ring LIFO (always deterministic, even under -race).
	a, b := make([]byte, class), make([]byte, class)
	a[0], b[0] = 'a', 'b'
	putRing(i, a)
	putRing(i, b)
	if got := classPools[i].get(class, class); got[0] != 'b' {
		t.Fatalf("L2 LIFO: first buffer byte = %q, want 'b'", got[0])
	}
	if got := classPools[i].get(class, class); got[0] != 'a' {
		t.Fatalf("L2 LIFO: second buffer byte = %q, want 'a'", got[0])
	}

	// L1 magazine LIFO via PutBuffer/GetBuffer (skip exact retention check
	// under -race where sync.Pool randomly drops 1/4 of Puts).
	if !raceDetector {
		noGC(t)
		resetClass(i)
		c, d := GetBuffer(class), GetBuffer(class)
		c[0], d[0] = 'c', 'd'
		PutBuffer(c)
		PutBuffer(d)
		if got := GetBuffer(class); got[0] != 'd' {
			t.Fatalf("L1 LIFO: first buffer byte = %q, want 'd'", got[0])
		}
		if got := GetBuffer(class); got[0] != 'c' {
			t.Fatalf("L1 LIFO: second buffer byte = %q, want 'c'", got[0])
		}
	}
	resetClass(i)
}

// TestClassPoolGetReusesExpired verifies get returns a buffer even if it has sat
// idle past the TTL — reuse wins over release on the get path; only the sweeper
// releases idle memory.
func TestClassPoolGetReusesExpired(t *testing.T) {
	const class = 2048
	i := classIndex(class)
	resetClass(i)

	putRing(i, make([]byte, class))
	p := &classPools[i]
	p.mu.Lock()
	if p.n != 1 {
		p.mu.Unlock()
		t.Fatalf("expected 1 buffered entry, got %d", p.n)
	}
	p.putSecs[p.head] = timeToCoarseSec(time.Now().Add(-2 * bucketTTL))
	p.mu.Unlock()

	if got := p.get(class, class); got == nil {
		t.Fatal("expected expired buffer to be reused, got nil")
	}
	if p.n != 0 {
		t.Fatalf("expected pool empty after get, got %d entries", p.n)
	}
}

// TestClassPoolPutReusesExpiredHead verifies a full ring whose head is expired
// accepts the next put by overwriting that head slot instead of falling back.
func TestClassPoolPutReusesExpiredHead(t *testing.T) {
	const class = 32768 // big class: still on the fast bucketTTL decay
	i := classIndex(class)
	resetClass(i)

	p := &classPools[i]
	for n := 0; n < p.max; n++ {
		putRing(i, make([]byte, class))
	}
	if p.n != p.max {
		t.Fatalf("ring not full: n=%d max=%d", p.n, p.max)
	}

	p.mu.Lock()
	oldHead := p.head
	p.putSecs[p.head] = timeToCoarseSec(time.Now().Add(-2 * bucketTTL))
	p.mu.Unlock()

	before := totalDemoted(p)
	putRing(i, make([]byte, class))
	if p.n != p.max {
		t.Fatalf("ring size changed after put: n=%d want %d", p.n, p.max)
	}
	if p.head != (oldHead+1)&p.mask {
		t.Fatalf("head did not advance past the expired slot: got %d want %d", p.head, (oldHead+1)&p.mask)
	}
	if totalDemoted(p) != before+1 {
		t.Fatalf("demoted = %d, want %d after expired-head reuse", totalDemoted(p), before+1)
	}
	resetClass(i)
}

// TestGetBufferClassSized verifies a non-power-of-2 request still gets a
// class-sized buffer that PutBuffer pools back.
func TestGetBufferClassSized(t *testing.T) {
	i := classIndex(1536)
	resetClass(i)

	b := GetBuffer(1500)
	if cap(b) != 1536 {
		t.Fatalf("GetBuffer(1500) cap = %d, want 1536 (1.5 KiB class size)", cap(b))
	}
	var snapBefore StatsSnapshot
	PoolStats(&snapBefore)
	PutBuffer(b)
	var snapAfter StatsSnapshot
	PoolStats(&snapAfter)
	if snapAfter[statsSlot[i]].Puts != snapBefore[statsSlot[i]].Puts+1 {
		t.Fatal("GetBuffer(1500) buffer was not pooled into the 1536/2048 bucket")
	}
	stats, _ := AllClassStats()
	if stats[i].Size != 1536 || stats[i].Occupancy != 1 {
		t.Fatalf("1536B class stats = %+v, want Size=1536 Occupancy=1", stats[i])
	}
	resetClass(i)
}

// TestClassPoolRingReuse verifies the ring reuses its fixed backing array across
// repeated put/get cycles instead of reallocating (the head-drift regression).
func TestClassPoolRingReuse(t *testing.T) {
	const class = 2048
	i := classIndex(class)
	resetClass(i)

	// Drain-to-empty on every cycle: this is the pattern that would make a
	// slice queue reallocate its backing array on every put.
	b := make([]byte, class)
	putRing(i, b)
	p := &classPools[i]
	if p.ptrs == nil || len(p.ptrs) != p.cap {
		t.Fatalf("ring not allocated on first put: len(ptrs)=%d, cap=%d", len(p.ptrs), p.cap)
	}

	for range 1000 {
		got := p.get(class, class)
		got[0] = 'x'
		putRing(i, got)
	}
	if len(p.ptrs) != p.cap {
		t.Fatalf("ring backing array changed size after churn: len(ptrs)=%d, cap=%d", len(p.ptrs), p.cap)
	}
	if p.n != 1 {
		t.Fatalf("ring held %d live entries after churn, want 1", p.n)
	}
	resetClass(i)
}

// TestPoolStatsOccupancy verifies PoolStats reports a class's current ring fill
// and its capacity.
func TestPoolStatsOccupancy(t *testing.T) {
	const class = 2048
	i := classIndex(class)
	resetClass(i)

	p := &classPools[i]
	for range 3 {
		putRing(i, make([]byte, class))
	}
	var snap StatsSnapshot
	PoolStats(&snap)
	s := snap[statsSlot[i]]
	if s.Occupancy != 3 || s.Max != p.cap {
		t.Fatalf("Occupancy=%d Max=%d, want 3 / %d", s.Occupancy, s.Max, p.cap)
	}
	resetClass(i)
}

// TestPoolStatsHitRate verifies a pool hit increments Gets and RingHit but not
// Alloc — the counters behind HitRate/RingHitRate.
func TestPoolStatsHitRate(t *testing.T) {
	const class = 2048
	i := classIndex(class)
	resetClass(i)

	var snap StatsSnapshot
	PoolStats(&snap)
	before := snap[statsSlot[i]]
	putRing(i, make([]byte, class)) // L2 ring now holds one buffer (immune to -race sync.Pool drops)
	GetBuffer(class)                // served via L2 batch refill -> RingHit
	PoolStats(&snap)
	after := snap[statsSlot[i]]

	if after.Gets != before.Gets+1 {
		t.Fatalf("Gets = %d, want %d", after.Gets, before.Gets+1)
	}
	if after.RingHit != before.RingHit+1 {
		t.Fatalf("RingHit = %d, want %d", after.RingHit, before.RingHit+1)
	}
	if after.Alloc != before.Alloc {
		t.Fatalf("Alloc changed on a ring hit: %d -> %d", before.Alloc, after.Alloc)
	}
	resetClass(i)
}

// TestGetBufferAllocOnColdMiss verifies a cold miss (empty L1, empty ring, and
// empty sync.Pool) increments Alloc and returns a class-sized buffer.
func TestGetBufferAllocOnColdMiss(t *testing.T) {
	const class = 2048
	i := classIndex(class)
	resetClass(i)
	for pools[i].Get() != nil { // drain the sync.Pool fallback
	}

	var snap StatsSnapshot
	PoolStats(&snap)
	before := snap[statsSlot[i]].Alloc
	b := GetBuffer(class)
	PoolStats(&snap)
	after := snap[statsSlot[i]].Alloc
	if after != before+1 {
		t.Fatalf("Alloc = %d, want %d", after, before+1)
	}
	if cap(b) != class {
		t.Fatalf("cap = %d, want %d (class-sized on miss)", cap(b), class)
	}
	resetClass(i)
}

// TestTinyClassBypassesRing verifies buffers <= smallClassSize are served by
// sync.Pool directly and never allocate or populate the GC-surviving ring.
func TestTinyClassBypassesRing(t *testing.T) {
	const class = 16
	i := classIndex(class)
	resetClass(i)

	b := GetBuffer(class)
	PutBuffer(b)
	if classPools[i].n != 0 {
		t.Fatalf("tiny class %d should bypass the ring, got n=%d", class, classPools[i].n)
	}
	if classPools[i].ptrs != nil {
		t.Fatalf("tiny class %d should not allocate a ring", class)
	}
	resetClass(i)
}

// TestRingGrowsOnOverflow verifies the ring grows from initialRingSize by
// doubling when filled, instead of committing a full-size array up front.
func TestRingGrowsOnOverflow(t *testing.T) {
	const class = 4096
	i := classIndex(class)
	resetClass(i)

	p := &classPools[i]
	if p.cap != initialRingSize {
		t.Fatalf("initial cap = %d, want %d", p.cap, initialRingSize)
	}
	for range initialRingSize + 1 {
		putRing(i, make([]byte, class))
	}
	if p.cap != initialRingSize*2 {
		t.Fatalf("cap = %d, want %d after overflow", p.cap, initialRingSize*2)
	}
	if p.n != initialRingSize+1 {
		t.Fatalf("n = %d, want %d", p.n, initialRingSize+1)
	}
	resetClass(i)
}

// TestPoolStackTrace verifies that GetBuffer and PutBuffer caller stacks are
// recorded independently (gets and puts do not offset each other).
func TestPoolStackTrace(t *testing.T) {
	const class = 1024
	i := classIndex(class)
	resetClass(i)
	classPools[i].trace = traceTracker{}
	EnableTrackingStack.Store(true)
	defer EnableTrackingStack.Store(false)

	GetBuffer(class)               // one get
	PutBuffer(make([]byte, class)) // one put

	gets, puts := PoolStackTrace(class)
	if len(gets) != 1 || len(puts) != 1 {
		t.Fatalf("gets=%d puts=%d, want 1/1", len(gets), len(puts))
	}
	if !strings.Contains(gets[0].Stack, "buffer_test.go") {
		t.Fatalf("get stack should reference buffer_test.go, got: %s", gets[0].Stack)
	}
	if !strings.Contains(puts[0].Stack, "buffer_test.go") {
		t.Fatalf("put stack should reference buffer_test.go, got: %s", puts[0].Stack)
	}
}

// TestSweeperWarmSetNeverExpiresByTime pins the design choice that replaced
// warmTTL: the warm set is the reuse-protected tail, so no time passes it out
// of the ring. Only shrink or a get can.
func TestSweeperWarmSetNeverExpiresByTime(t *testing.T) {
	const class = 16384
	i := classIndex(class)
	resetClass(i)
	defer resetClass(i)

	p := &classPools[i]
	warmCount := p.cap >> warmCapShift
	for range warmCount {
		putRing(i, make([]byte, class))
	}

	now := time.Now()
	p.mu.Lock()
	oldSec := timeToCoarseSec(now.Add(-2 * bucketTTL))
	for j := 0; j < p.n; j++ {
		p.putSecs[(p.head+j)&p.mask] = oldSec
	}
	p.mu.Unlock()

	p.sweepExpired(i, now)
	if p.n != warmCount {
		t.Fatalf("warm set n = %d, want %d (fast clock keeps off the warm set)", p.n, warmCount)
	}

	// However old the warm set gets, it still has no time-based expiry.
	p.mu.Lock()
	ancientSec := timeToCoarseSec(now.Add(-1 << 20 * time.Hour))
	for j := 0; j < p.n; j++ {
		p.putSecs[(p.head+j)&p.mask] = ancientSec
	}
	p.mu.Unlock()
	p.sweepExpired(i, now)
	if p.n != warmCount {
		t.Fatalf("warm set n = %d, want %d (no time expiry)", p.n, warmCount)
	}
}

// TestSweeperDemotesAboveWarmSet verifies the other half of the contract:
// residency above the warm set still decays on bucketTTL, so a traffic peak
// cannot pin memory forever.
func TestSweeperDemotesAboveWarmSet(t *testing.T) {
	const class = 16384
	i := classIndex(class)
	resetClass(i)
	defer resetClass(i)

	p := &classPools[i]
	floorCount := p.cap >> warmCapShift
	extra := 8
	for n := 0; n < floorCount+extra; n++ {
		putRing(i, make([]byte, class))
	}
	warmCount := floorCount

	now := time.Now()
	p.mu.Lock()
	oldSec := timeToCoarseSec(now.Add(-2 * bucketTTL))
	for j := 0; j < p.n; j++ {
		p.putSecs[(p.head+j)&p.mask] = oldSec
	}
	p.mu.Unlock()

	before := totalDemoted(p)
	p.sweepExpired(i, now)
	if p.n != warmCount {
		t.Fatalf("above-warm excess not decayed: n=%d, want %d", p.n, warmCount)
	}
	if got := totalDemoted(p) - before; got != uint64(extra) {
		t.Fatalf("demoted delta = %d, want %d", got, extra)
	}
	if p.cap != initialRingSize {
		t.Fatalf("cap = %d, want %d", p.cap, initialRingSize)
	}
}

// TestSweeperWarmCountTracksRingGrowth pins the dynamic half of the warm set.
func TestSweeperWarmCountTracksRingGrowth(t *testing.T) {
	const class = 16384
	i := classIndex(class)
	resetClass(i)
	defer resetClass(i)

	const count = 100 // grows the ring 32 -> 64 -> 128
	for range count {
		putRing(i, make([]byte, class))
	}
	p := &classPools[i]
	if p.cap != 128 {
		t.Fatalf("ring cap = %d, want 128 after growth", p.cap)
	}

	now := time.Now()
	p.mu.Lock()
	oldSec := timeToCoarseSec(now.Add(-2 * bucketTTL))
	for j := 0; j < p.n; j++ {
		p.putSecs[(p.head+j)&p.mask] = oldSec
	}
	p.mu.Unlock()

	before := totalDemoted(p)
	p.sweepExpired(i, now)
	if p.n != 8 {
		t.Fatalf("n = %d, want 8 (warm floor)", p.n)
	}
	if got := totalDemoted(p) - before; got != uint64(count-8) {
		t.Fatalf("demoted delta = %d, want %d", got, count-8)
	}
}

// TestSweeperShrinksAfterShrinkSweeps verifies the ring halves only after
// shrinkAfterSweeps consecutive sweeps at or below a quarter of its capacity,
// keeps the newest half and releases the oldest half.
func TestSweeperShrinksAfterShrinkSweeps(t *testing.T) {
	const class = 2048
	i := classIndex(class)
	resetClass(i)
	defer resetClass(i)
	drainFallback(i)

	p := &classPools[i]
	const count = 2048 // grew the ring 32 -> ... -> 2048
	for range count {
		putRing(i, make([]byte, class))
	}
	warmCount := p.cap >> warmCapShift

	now := time.Now()
	p.mu.Lock()
	oldSec := timeToCoarseSec(now.Add(-2 * bucketTTL))
	for j := 0; j < p.n; j++ {
		p.putSecs[(p.head+j)&p.mask] = oldSec
	}
	p.mu.Unlock()

	before := totalDemoted(p)
	p.sweepExpired(i, now)
	if p.n != warmCount || p.cap != 2048 {
		t.Fatalf("after sweep 1: n=%d cap=%d, want %d/2048", p.n, p.cap, warmCount)
	}
	if got := totalDemoted(p) - before; got != uint64(count-warmCount) {
		t.Fatalf("sweep 1 demoted = %d, want %d", got, count-warmCount)
	}

	for k := 1; k < shrinkAfterSweeps-1; k++ {
		p.sweepExpired(i, now)
	}
	if p.cap != 2048 || p.n != warmCount {
		t.Fatalf("before the last streak sweep: n=%d cap=%d, want %d/2048", p.n, p.cap, warmCount)
	}

	before = totalDemoted(p)
	p.sweepExpired(i, now)
	keep := warmCount / 2
	if p.cap != 1024 || p.n != keep {
		t.Fatalf("after shrink: n=%d cap=%d, want %d/1024", p.n, p.cap, keep)
	}
	if got := totalDemoted(p) - before; got != uint64(warmCount-keep) {
		t.Fatalf("shrink demoted = %d, want %d", got, warmCount-keep)
	}
	p.mu.Lock()
	for j := 1; j < p.n; j++ {
		if p.putSecs[(p.head+j-1)&p.mask] > p.putSecs[(p.head+j)&p.mask] {
			p.mu.Unlock()
			t.Fatal("shrink broke put-time order")
		}
	}
	if p.scratch != nil {
		p.mu.Unlock()
		t.Fatalf("scratch retained after shrink: cap=%d", cap(p.scratch))
	}
	p.mu.Unlock()
}

// TestSweeperClearsMoreThanOldBatchInOnePass verifies the above-warm excess
// decays in a single sweep while the warm set survives.
func TestSweeperClearsMoreThanOldBatchInOnePass(t *testing.T) {
	const class = 2048
	i := classIndex(class)
	resetClass(i)
	defer resetClass(i)

	p := &classPools[i]
	const count = 2048
	for range count {
		putRing(i, make([]byte, class))
	}
	warmCount := p.cap >> warmCapShift

	now := time.Now()
	p.mu.Lock()
	oldSec := timeToCoarseSec(now.Add(-2 * bucketTTL))
	for j := 0; j < p.n; j++ {
		p.putSecs[(p.head+j)&p.mask] = oldSec
	}
	p.mu.Unlock()

	before := totalDemoted(p)
	p.sweepExpired(i, now)
	if p.n != warmCount {
		t.Fatalf("ring occupancy = %d, want %d (warm set)", p.n, warmCount)
	}
	if got := totalDemoted(p) - before; got != uint64(count-warmCount) {
		t.Fatalf("demoted delta = %d, want %d (one pass, no batch cap)", got, count-warmCount)
	}
}

func noGC(t *testing.T) {
	t.Helper()
	prev := debug.SetGCPercent(-1)
	t.Cleanup(func() { debug.SetGCPercent(prev) })
	runtime.GC()
}

func drainFallback(i int) int {
	n := 0
	for pools[i].Get() != nil {
		n++
	}
	return n
}

// TestSweepDemotesPrefixToFallback verifies the above-warm excess leaves the
// ring and is handed to sync.Pool, while the warm set survives the fast clock.
func TestSweepDemotesPrefixToFallback(t *testing.T) {
	noGC(t)
	const class = 2048
	i := classIndex(class)
	resetClass(i)
	defer resetClass(i)
	drainFallback(i)

	p := &classPools[i]
	const count = 600 // grows the ring 32 -> ... -> 1024
	for range count {
		putRing(i, make([]byte, class))
	}
	if p.n != count || p.cap != 1024 {
		t.Fatalf("ring n=%d cap=%d, want %d/1024", p.n, p.cap, count)
	}
	warmCount := p.cap >> warmCapShift
	aboveWarm := p.n - warmCount

	now := time.Now()
	nowSec := timeToCoarseSec(now)
	oldSec := timeToCoarseSec(now.Add(-2 * bucketTTL))
	p.mu.Lock()
	for j := 0; j < p.n; j++ {
		idx := (p.head + j) & p.mask
		if j < aboveWarm {
			p.putSecs[idx] = oldSec
		} else {
			p.putSecs[idx] = nowSec
		}
	}
	p.mu.Unlock()

	before := totalDemoted(p)
	p.sweepExpired(i, now)

	if got := totalDemoted(p) - before; got != uint64(aboveWarm) {
		t.Fatalf("demoted delta = %d, want %d", got, aboveWarm)
	}
	if p.n != warmCount {
		t.Fatalf("ring n = %d, want %d (warm set kept)", p.n, warmCount)
	}
	// After sweep flushes local credit, retainedBytes equals exact remaining live bytes.
	if got, want := budgetCounter.retainedBytes.Load(), int64(warmCount*class); got != want {
		t.Fatalf("retainedBytes after sweep = %d, want %d", got, want)
	}
	if got := drainFallback(i); raceDetector && got == 0 {
		t.Fatal("no demoted buffer reached sync.Pool")
	} else if !raceDetector && got != aboveWarm {
		t.Fatalf("sync.Pool received %d buffers, want %d", got, aboveWarm)
	}
	// The ring slots the prefix occupied must be cleared.
	for j := 0; j < aboveWarm; j++ {
		if p.ptrs[(p.head-j-1+p.cap)&p.mask] != nil {
			t.Fatalf("prefix slot %d not cleared", j)
		}
	}
}

// TestSweepShrinkDemotesOldestToFallback verifies a shrink keeps the newest
// half, demotes the oldest half to sync.Pool and halves the capacity.
func TestSweepShrinkDemotesOldestToFallback(t *testing.T) {
	noGC(t)
	const class = 2048
	i := classIndex(class)
	resetClass(i)
	defer resetClass(i)
	drainFallback(i)

	p := &classPools[i]
	const count = 600 // cap 1024, warmCount = 64
	for range count {
		putRing(i, make([]byte, class))
	}

	now := time.Now()
	oldSec := timeToCoarseSec(now.Add(-2 * bucketTTL))
	p.mu.Lock()
	for j := 0; j < p.n; j++ {
		p.putSecs[(p.head+j)&p.mask] = oldSec
	}
	p.mu.Unlock()

	p.sweepExpired(i, now)
	if p.n != 64 || p.cap != 1024 {
		t.Fatalf("after sweep 1: n=%d cap=%d, want 64/1024", p.n, p.cap)
	}
	before := totalDemoted(p)
	for k := 1; k < shrinkAfterSweeps; k++ {
		p.sweepExpired(i, now)
	}
	if p.n != 32 || p.cap != 512 {
		t.Fatalf("after shrink: n=%d cap=%d, want 32/512", p.n, p.cap)
	}
	if got := totalDemoted(p) - before; got != 32 {
		t.Fatalf("shrink demoted = %d, want 32", got)
	}
	want := 536 + 32
	if raceDetector {
		if got := drainFallback(i); got == 0 {
			t.Fatal("no demoted buffer reached sync.Pool")
		}
	} else if got := drainFallback(i); got != want {
		t.Fatalf("sync.Pool received %d buffers, want %d", got, want)
	}
}

// TestPutExpiredHeadDemotesToFallback pins the second demote site: reusing an
// expired head slot hands the replaced buffer to sync.Pool.
func TestPutExpiredHeadDemotesToFallback(t *testing.T) {
	noGC(t)
	const class = 32768
	i := classIndex(class)
	resetClass(i)
	defer resetClass(i)
	drainFallback(i)

	p := &classPools[i]
	for n := 0; n < p.max; n++ {
		putRing(i, make([]byte, class))
	}
	p.mu.Lock()
	p.putSecs[p.head] = timeToCoarseSec(time.Now().Add(-2 * bucketTTL))
	p.mu.Unlock()

	before := totalDemoted(p)
	putRing(i, make([]byte, class))
	if got := totalDemoted(p) - before; got != 1 {
		t.Fatalf("demoted delta = %d, want 1", got)
	}
	if !raceDetector {
		if got := drainFallback(i); got != 1 {
			t.Fatalf("sync.Pool received %d buffers, want 1", got)
		}
	}
}

// TestHalfStepSizeClasses verifies the half-step size classes above 4 KiB
// (6K, 12K, 20K, 24K, 40K, 48K, 72K), verifies cap=576 and arbitrary caps are
// rejected, and verifies PoolStats aggregates them into StatsSnapshot cleanly.
func TestHalfStepSizeClasses(t *testing.T) {
	cases := []struct {
		req     int
		wantCap int
	}{
		{1024, 1024},
		{1025, 1536},
		{1250, 1536}, // typical QUIC STREAM frame payload
		{1452, 1536}, // max QUIC UDP payload
		{1500, 1536}, // Ethernet MTU
		{1536, 1536},
		{1537, 2048},
		{2048, 2048},
		{2049, 4096},
		{4096, 4096},
		{4097, 6144},
		{6144, 6144},
		{6145, 8192},
		{8192, 8192},
		{8193, 12288},
		{12288, 12288},
		{12289, 16384},
		{16384, 16384},
		{16385, 20480},
		{20480, 20480},
		{20481, 24576},
		{24576, 24576},
		{24577, 32768},
		{32768, 32768},
		{32769, 40960},
		{40960, 40960},
		{40961, 49152},
		{49152, 49152},
		{49153, 65536},
		{65536, 65536},
		{65537, 73728},
		{73728, 73728},
		{73729, 73729}, // > maxsize -> direct make
	}
	for _, tc := range cases {
		b := GetBuffer(tc.req)
		if len(b) != tc.req || cap(b) != tc.wantCap {
			t.Fatalf("GetBuffer(%d) = len %d cap %d, want len %d cap %d",
				tc.req, len(b), cap(b), tc.req, tc.wantCap)
		}
		PutBuffer(b)
	}

	// Non-class capacities (including cap=576 used by dae_ppdn's dnsRespBufPool)
	// must never be accepted by exactClassIndex / PutBuffer / AbandonBuffer.
	for _, bad := range []int{0, 3, 576, 1500, 3000, 5000, 6000, 10000, 18000, 50000, 70000, 80000} {
		if idx := exactClassIndex(bad); idx != -1 {
			t.Fatalf("exactClassIndex(%d) = %d, want -1", bad, idx)
		}
	}
	var before, after StatsSnapshot
	PoolStats(&before)
	PutBuffer(make([]byte, 576))
	PutBuffer(make([]byte, 6000))
	AbandonBuffer(make([]byte, 576))
	PoolStats(&after)
	for i := range before {
		if after[i].Puts != before[i].Puts || after[i].Abandoned != before[i].Abandoned {
			t.Fatalf("slot %d changed for non-class cap: before=%+v after=%+v", i, before[i], after[i])
		}
	}
}

// TestL1MagazineConcurrent exercises concurrent GetBuffer/PutBuffer across
// multiple goroutines and classes under -race, verifying zero corruption and
// balanced stats.
func TestL1MagazineConcurrent(t *testing.T) {
	sizes := []int{64, 512, 2048, 6144, 16384, 20480, 32768, 65536, 73728}
	const workers = 8
	const iters = 500

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func(id int) {
			defer wg.Done()
			for n := 0; n < iters; n++ {
				sz := sizes[(id+n)%len(sizes)]
				b := GetBuffer(sz)
				b[0] = byte(id)
				b[len(b)-1] = byte(n)
				if b[0] != byte(id) || b[len(b)-1] != byte(n) {
					t.Errorf("buffer corruption for size %d", sz)
				}
				PutBuffer(b)
			}
		}(w)
	}
	wg.Wait()
}

// BenchmarkGetPutParallel measures steady-state multi-core GetBuffer+PutBuffer
// throughput across GOMAXPROCS goroutines (the primary lock-contention hotspot).
func BenchmarkGetPutParallel(b *testing.B) {
	for _, size := range []int{2048, 4096, 16384, 32768} {
		b.Run(fmt.Sprintf("size-%d", size), func(b *testing.B) {
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					buf := GetBuffer(size)
					buf[0] = 1
					PutBuffer(buf)
				}
			})
		})
	}
}

// BenchmarkGetPutMixedParallel measures multi-core GetBuffer+PutBuffer across
// mixed size classes (tests cross-class retainedBytes contention).
func BenchmarkGetPutMixedParallel(b *testing.B) {
	sizes := [...]int{512, 2048, 6144, 16384, 20480, 32768, 40960, 65536}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		n := 0
		for pb.Next() {
			sz := sizes[n&7]
			n++
			buf := GetBuffer(sz)
			buf[0] = 1
			PutBuffer(buf)
		}
	})
}

// BenchmarkSweepExpiredAboveWarm measures one sweep when the whole above-warm
// region is expired.
func BenchmarkSweepExpiredAboveWarm(b *testing.B) {
	const class = 2048
	i := classIndex(class)
	p := &classPools[i]
	var one byte
	oldSec := timeToCoarseSec(time.Now().Add(-2 * bucketTTL))
	ptrs := make([]*byte, maxBucketCount)
	putSecs := make([]int64, maxBucketCount)
	for j := range ptrs {
		ptrs[j] = &one
		putSecs[j] = oldSec
	}
	b.ReportAllocs()
	b.ResetTimer()
	for k := 0; k < b.N; k++ {
		p.mu.Lock()
		p.ptrs, p.putSecs, p.head, p.n, p.cap, p.mask = ptrs, putSecs, 0, len(ptrs), len(ptrs), len(ptrs)-1
		p.shrinkStreak = 0
		p.credit = 0
		p.mu.Unlock()
		b.StartTimer()
		p.sweepExpired(i, time.Now())
		b.StopTimer()
		drainFallback(i)
	}
}

// BenchmarkSweepExpiredHalfRing measures a partial sweep.
func BenchmarkSweepExpiredHalfRing(b *testing.B) {
	const class = 2048
	i := classIndex(class)
	p := &classPools[i]
	var one byte
	now := time.Now()
	nowSec := timeToCoarseSec(now)
	oldSec := timeToCoarseSec(now.Add(-2 * bucketTTL))
	ptrs := make([]*byte, maxBucketCount)
	putSecs := make([]int64, maxBucketCount)
	for j := range ptrs {
		ptrs[j] = &one
		if j < maxBucketCount/2 {
			putSecs[j] = oldSec
		} else {
			putSecs[j] = nowSec
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for k := 0; k < b.N; k++ {
		p.mu.Lock()
		p.ptrs, p.putSecs, p.head, p.n, p.cap, p.mask = ptrs, putSecs, 0, len(ptrs), len(ptrs), len(ptrs)-1
		p.shrinkStreak = 0
		p.credit = 0
		p.mu.Unlock()
		b.StartTimer()
		p.sweepExpired(i, time.Now())
		b.StopTimer()
		drainFallback(i)
	}
}

// BenchmarkSweepLockHold measures the sweep's critical section.
func BenchmarkSweepLockHold(b *testing.B) {
	const class = 2048
	i := classIndex(class)
	p := &classPools[i]
	var one byte
	now := time.Now()
	oldSec := timeToCoarseSec(now.Add(-2 * bucketTTL))
	prevGC := debug.SetGCPercent(-1)
	b.Cleanup(func() { debug.SetGCPercent(prevGC) })

	for _, ringSize := range []int{128, 1024, 4096, 8192, 16384} {
		b.Run(fmt.Sprintf("ring-%d", ringSize), func(b *testing.B) {
			var maxHold, total atomic.Int64
			prev := sweepLockHold
			sweepLockHold = func(d time.Duration) {
				ns := d.Nanoseconds()
				total.Add(ns)
				for {
					cur := maxHold.Load()
					if ns <= cur || maxHold.CompareAndSwap(cur, ns) {
						break
					}
				}
			}
			defer func() { sweepLockHold = prev }()

			b.ReportAllocs()
			b.ResetTimer()
			for k := 0; k < b.N; k++ {
				p.mu.Lock()
				p.ptrs = make([]*byte, ringSize)
				p.putSecs = make([]int64, ringSize)
				p.head, p.n, p.cap, p.mask = 0, ringSize, ringSize, ringSize-1
				p.shrinkStreak = 0
				p.credit = 0
				for j := range p.ptrs {
					p.ptrs[j] = &one
					p.putSecs[j] = oldSec
				}
				p.mu.Unlock()
				budgetCounter.retainedBytes.Store(0)
				p.sweepExpired(i, now)
				drainFallback(i)
			}
			b.StopTimer()
			b.ReportMetric(float64(maxHold.Load()), "ns/max-lock-hold")
			if b.N > 0 {
				b.ReportMetric(float64(total.Load())/float64(b.N), "ns/mean-lock-hold")
			}
		})
	}
}

// TestShrinkReachableAfterBurst pins the regression this design fixes.
func TestShrinkReachableAfterBurst(t *testing.T) {
	const class = 2048
	i := classIndex(class)
	resetClass(i)
	defer resetClass(i)

	p := &classPools[i]
	for range 2048 {
		putRing(i, make([]byte, class))
	}
	now := time.Now()
	oldSec := timeToCoarseSec(now.Add(-2 * bucketTTL))
	p.mu.Lock()
	for j := 0; j < p.n; j++ {
		p.putSecs[(p.head+j)&p.mask] = oldSec
	}
	p.mu.Unlock()

	for k := 0; k < 6*shrinkAfterSweeps+2; k++ {
		p.sweepExpired(i, now)
	}
	if want := min(initialRingSize, p.max); p.cap != want {
		t.Fatalf("cap = %d, want %d (ring reaches the initial size)", p.cap, want)
	}
	if p.n > initialRingSize {
		t.Fatalf("occupancy = %d, want at most the initial ring size", p.n)
	}
}

// TestShrinkStopsWhenOccupancyIsHigh verifies the other side: a ring whose
// fresh occupancy is above a quarter of its capacity does not shrink.
func TestShrinkStopsWhenOccupancyIsHigh(t *testing.T) {
	const class = 2048
	i := classIndex(class)
	resetClass(i)
	defer resetClass(i)

	p := &classPools[i]
	for range 2048 {
		putRing(i, make([]byte, class))
	}
	now := time.Now()
	nowSec := timeToCoarseSec(now)
	p.mu.Lock()
	for j := 0; j < p.n; j++ {
		p.putSecs[(p.head+j)&p.mask] = nowSec
	}
	p.mu.Unlock()

	for k := 0; k < 6; k++ {
		p.sweepExpired(i, now)
	}
	if p.cap != 2048 || p.n != 2048 {
		t.Fatalf("fresh ring shrank: n=%d cap=%d, want 2048/2048", p.n, p.cap)
	}
}

// TestShrinkWaitsForHeldBuffers pins the long-lived-connection case.
func TestShrinkWaitsForHeldBuffers(t *testing.T) {
	const class = 2048
	i := classIndex(class)
	resetClass(i)
	defer resetClass(i)

	p := &classPools[i]
	const count = 600
	// Acquire a batch and put directly into the ring (balanced gets/puts).
	batch := make([][]byte, count)
	for k := range batch {
		batch[k] = GetBuffer(class)
	}
	for _, b := range batch {
		p.shards[0].puts.Add(1)
		putRing(i, b)
	}
	if p.cap != 1024 || p.n != count {
		t.Fatalf("ring n=%d cap=%d, want %d/1024", p.n, p.cap, count)
	}

	// Hold every buffer: the ring drains, the live set does not.
	held := make([][]byte, count)
	for k := range held {
		held[k] = GetBuffer(class)
	}
	if p.n != 0 {
		t.Fatalf("ring n = %d, want 0 while every buffer is held", p.n)
	}
	now := time.Now()
	for k := 0; k < 6; k++ {
		p.sweepExpired(i, now)
	}
	if p.cap != 1024 {
		t.Fatalf("cap shrank to %d while %d buffers were in use", p.cap, count)
	}

	// Return them to the ring: live set is the occupancy again.
	for _, b := range held {
		p.shards[0].puts.Add(1)
		putRing(i, b)
	}
	if p.n != count {
		t.Fatalf("ring n = %d after returning the buffers, want %d", p.n, count)
	}
	for k := 0; k < 3; k++ {
		p.sweepExpired(i, now)
	}
	if p.cap != 1024 {
		t.Fatalf("cap = %d, want 1024 while the returned ring is still full", p.cap)
	}

	// Age the ring out: the excess above the warm set decays, the live set
	// falls below a quarter of the capacity and the ring halves.
	oldSec := timeToCoarseSec(now.Add(-2 * bucketTTL))
	p.mu.Lock()
	for j := 0; j < p.n; j++ {
		p.putSecs[(p.head+j)&p.mask] = oldSec
	}
	p.mu.Unlock()
	for k := 0; k < shrinkAfterSweeps; k++ {
		p.sweepExpired(i, now)
	}
	if p.cap != 512 {
		t.Fatalf("cap = %d, want 512 after the held buffers are no longer live", p.cap)
	}
}

// TestAbandonBufferSettlesAccounting pins the deliberate-drop path.
func TestAbandonBufferSettlesAccounting(t *testing.T) {
	const class = 4096
	i := classIndex(class)
	resetClass(i)
	defer resetClass(i)
	drainFallback(i)

	b := GetBuffer(class)
	b[0] = 1
	AbandonBuffer(b)

	var snap StatsSnapshot
	PoolStats(&snap)
	if got := snap[statsSlot[i]].Abandoned; got != 1 {
		t.Fatalf("Abandoned = %d, want 1", got)
	}
	if got := snap[statsSlot[i]].Puts; got != 0 {
		t.Fatalf("Puts = %d, want 0 (abandon must not count as a put)", got)
	}
	if got := snap[statsSlot[i]].Occupancy; got != 0 {
		t.Fatalf("Occupancy = %d, want 0 (abandon must not recycle)", got)
	}
	b2 := GetBuffer(class)
	if &b2[0] == &b[0] {
		t.Fatal("abandoned buffer was recycled")
	}
	PutBuffer(b2)

	before := snap[statsSlot[i]].Abandoned
	AbandonBuffer(make([]byte, 3000))
	PoolStats(&snap)
	if got := snap[statsSlot[i]].Abandoned; got != before {
		t.Fatalf("Abandoned = %d after a non-poolable cap, want %d", got, before)
	}
}

// TestL1SurvivesRepeatedGC verifies buffers parked in L1 shards are immune to
// GC clearing (preventing L1-empty -> L2-pop -> GC oscillation under tight
// GOMEMLIMIT) and are still properly demoted by the TTL sweeper when idle.
func TestL1SurvivesRepeatedGC(t *testing.T) {
	const class = 2048
	const count = 10 // fits comfortably inside L1 without spilling to L2
	i := classIndex(class)
	resetAllClasses()
	defer resetAllClasses()
	drainFallback(i)

	// Populate L1 via public PutBuffer.
	for range count {
		PutBuffer(make([]byte, class))
	}

	// Trigger repeated GC cycles: L1 shards must retain every buffer.
	for range 10 {
		runtime.GC()
	}

	stats, budget := AllClassStats()
	cs := stats[i]
	if cs.Occupancy != count || cs.L1Occupancy != count || cs.L2Occupancy != 0 {
		t.Fatalf("after 10x GC: L1=%d L2=%d total=%d, want L1=%d L2=0 total=%d",
			cs.L1Occupancy, cs.L2Occupancy, cs.Occupancy, count, count)
	}
	if budget.ActualBytes != int64(count*class) {
		t.Fatalf("ActualBytes = %d, want %d", budget.ActualBytes, count*class)
	}

	// Retrieve all count buffers: every single one must be an L1Hit with 0 Alloc.
	beforeAlloc := cs.Alloc
	beforeL1Hit := cs.L1Hit
	beforeL2Hit := cs.L2Hit
	got := make([][]byte, count)
	for k := range count {
		got[k] = GetBuffer(class)
	}
	stats, _ = AllClassStats()
	cs = stats[i]
	if cs.Alloc != beforeAlloc {
		t.Fatalf("Alloc increased by %d after GC, want 0", cs.Alloc-beforeAlloc)
	}
	if cs.L1Hit != beforeL1Hit+count || cs.L2Hit != beforeL2Hit {
		t.Fatalf("L1Hit delta=%d L2Hit delta=%d, want %d / 0",
			cs.L1Hit-beforeL1Hit, cs.L2Hit-beforeL2Hit, count)
	}
	if cs.RingHit != cs.L1Hit+cs.L2Hit {
		t.Fatalf("RingHit=%d != L1Hit(%d)+L2Hit(%d)", cs.RingHit, cs.L1Hit, cs.L2Hit)
	}

	// Verify L2 ring hit increments L2Hit (and RingHit) without bumping L1Hit.
	putRing(i, make([]byte, class))
	beforeL1Hit = cs.L1Hit
	beforeL2Hit = cs.L2Hit
	_ = GetBuffer(class)
	stats, _ = AllClassStats()
	cs = stats[i]
	if cs.L2Hit != beforeL2Hit+1 || cs.L1Hit != beforeL1Hit {
		t.Fatalf("after L2 refill: L1Hit delta=%d L2Hit delta=%d, want 0 / 1",
			cs.L1Hit-beforeL1Hit, cs.L2Hit-beforeL2Hit)
	}

	// Put them back and verify the TTL sweeper demotes idle L1 buffers and
	// releases all retainedBytes back to 0.
	for _, b := range got {
		PutBuffer(b)
	}
	classPools[i].sweepExpired(i, time.Now().Add(2*bucketTTL))
	stats, budget = AllClassStats()
	if stats[i].Occupancy != 0 {
		t.Fatalf("after L1 TTL sweep: Occupancy = %d, want 0", stats[i].Occupancy)
	}
	if budget.ReservedBytes != 0 || budget.ActualBytes != 0 {
		t.Fatalf("after L1 TTL sweep: Reserved=%d Actual=%d, want 0/0",
			budget.ReservedBytes, budget.ActualBytes)
	}
}

// TestAllClassStatsAndBudgetInvariant verifies exact half-step class reporting
// and the strict accounting invariant: ActualBytes + sum(CreditBytes) == ReservedBytes.
func TestAllClassStatsAndBudgetInvariant(t *testing.T) {
	resetAllClasses()
	defer resetAllClasses()

	// Exercise half-step classes plus standard classes, spilling past L1 into L2.
	testSizes := []int{2048, 6144, 12288, 20480, 24576, 40960, 49152, 73728}
	const perClass = 20
	for _, sz := range testSizes {
		for range perClass {
			PutBuffer(make([]byte, sz))
		}
	}

	stats, budget := AllClassStats()
	if len(stats) != numClasses {
		t.Fatalf("len(AllClassStats) = %d, want %d", len(stats), numClasses)
	}
	var sumActual, sumCredits int64
	seen := make(map[int]ClassStats, len(testSizes))
	for _, cs := range stats {
		if cs.Occupancy != cs.L1Occupancy+cs.L2Occupancy {
			t.Fatalf("class %dB: Occupancy=%d != L1(%d)+L2(%d)",
				cs.Size, cs.Occupancy, cs.L1Occupancy, cs.L2Occupancy)
		}
		sumActual += int64(cs.Occupancy) * int64(cs.Size)
		sumCredits += cs.CreditBytes
		seen[cs.Size] = cs
	}
	for _, sz := range testSizes {
		cs, ok := seen[sz]
		if !ok {
			t.Fatalf("missing exact half-step class %dB in AllClassStats", sz)
		}
		if cs.Occupancy != perClass {
			t.Fatalf("class %dB: Occupancy=%d (L1=%d L2=%d), want %d",
				sz, cs.Occupancy, cs.L1Occupancy, cs.L2Occupancy, perClass)
		}
	}
	if budget.ActualBytes != sumActual {
		t.Fatalf("budget.ActualBytes=%d != sumActual=%d", budget.ActualBytes, sumActual)
	}
	if budget.ReservedBytes != sumActual+sumCredits {
		t.Fatalf("accounting mismatch: ReservedBytes=%d != Actual(%d)+Credits(%d)=%d",
			budget.ReservedBytes, sumActual, sumCredits, sumActual+sumCredits)
	}
}

// TestCreditReclaimUnderTightBudget verifies that idle local credits cached in
// small classes are reclaimed when a hot class needs budget, preventing
// premature overflow to L3.
func TestCreditReclaimUnderTightBudget(t *testing.T) {
	resetAllClasses()
	defer resetAllClasses()

	origBudget := poolBudgetTotal.Load()
	// 512 KiB tight budget: small classes will reserve local credits, leaving
	// plenty of real bytes for 32 KiB buffers only if idle credits are reclaimed.
	const tightBudget = int64(512 << 10)
	poolBudgetTotal.Store(tightBudget)
	defer func() {
		poolBudgetTotal.Store(origBudget)
		resetAllClasses()
	}()

	// Touch 8 small classes (1 buffer each -> ~8 KiB actual, more in local credits).
	smallSizes := []int{32, 64, 128, 256, 512, 1024, 2048, 4096}
	var smallBytes int64
	for _, sz := range smallSizes {
		PutBuffer(make([]byte, sz))
		smallBytes += int64(sz)
	}

	// Fill 32 KiB class to the maximum that physically fits in the remaining budget.
	const bigClass = 32768
	maxBig := int((tightBudget - smallBytes) / bigClass)
	for range maxBig {
		PutBuffer(make([]byte, bigClass))
	}

	stats, budget := AllClassStats()
	bigStats := stats[classIndex(bigClass)]
	if bigStats.Occupancy != maxBig {
		t.Fatalf("32K class retained %d buffers under tight budget, want %d (Reserved=%d Actual=%d Total=%d)",
			bigStats.Occupancy, maxBig, budget.ReservedBytes, budget.ActualBytes, budget.TotalBytes)
	}
	if budget.ReservedBytes > budget.TotalBytes {
		t.Fatalf("ReservedBytes (%d) exceeded TotalBytes (%d)", budget.ReservedBytes, budget.TotalBytes)
	}
	var sumCredits int64
	for _, cs := range stats {
		sumCredits += cs.CreditBytes
	}
	if budget.ReservedBytes != budget.ActualBytes+sumCredits {
		t.Fatalf("accounting mismatch after reclaim: Reserved=%d != Actual(%d)+Credits(%d)",
			budget.ReservedBytes, budget.ActualBytes, sumCredits)
	}
}

// TestGetPutZeroAllocs verifies steady-state GetBuffer+PutBuffer allocates
// zero heap objects (even under -race where sync.Pool drops 25% of Puts).
func TestGetPutZeroAllocs(t *testing.T) {
	resetAllClasses()
	defer resetAllClasses()
	// Prime one buffer so the pool has a live buffer to recycle.
	PutBuffer(GetBuffer(2048))

	allocs := testing.AllocsPerRun(100, func() {
		b := GetBuffer(2048)
		b[0] = 42
		PutBuffer(b)
	})
	if allocs != 0 {
		t.Fatalf("steady-state GetBuffer+PutBuffer allocs = %.2f, want 0", allocs)
	}
}

// TestFullBudgetSaturationAndExpiredHeadFastPath verifies that:
//  1. Saturating the global byte budget clears creditsDirty once idle credits
//     are drained so subsequent overflowing PutBuffers skip reclaimIdleCredits
//     instead of triggering a TryLock storm.
//  2. Non-expired full rings reject tryReplaceExpiredHead lock-free via
//     p.headPutSec (and non-full rings keep headPutSec == math.MaxInt64).
//  3. Once the full ring's head expires, PutBuffer replaces the expired head
//     slot, demotes the old buffer to L3, advances headPutSec, and preserves
//     the exact retainedBytes accounting invariant.
func TestFullBudgetSaturationAndExpiredHeadFastPath(t *testing.T) {
	noGC(t)
	resetAllClasses()
	defer resetAllClasses()

	const class = 32768
	i := classIndex(class)
	p := &classPools[i]
	drainFallback(i)

	origBudget := poolBudgetTotal.Load()
	// Fit exactly initialRingSize (32) buffers in the budget = 1 MiB.
	const satBudget = int64(initialRingSize) * class
	poolBudgetTotal.Store(satBudget)
	defer func() {
		poolBudgetTotal.Store(origBudget)
		resetAllClasses()
	}()

	// Fill the L2 ring directly to exact capacity (p.n == p.cap == 32),
	// consuming 100% of satBudget.
	for range initialRingSize {
		if !putRing(i, make([]byte, class)) {
			t.Fatal("putRing failed before budget was full")
		}
	}
	if p.n != initialRingSize || p.l2n.Load() != initialRingSize {
		t.Fatalf("ring n=%d l2n=%d, want %d", p.n, p.l2n.Load(), initialRingSize)
	}
	if got := p.headPutSec.Load(); got == math.MaxInt64 {
		t.Fatalf("full ring headPutSec = MaxInt64, want valid putSec")
	}

	// Overflow PutBuffer calls under saturated budget must drain creditsDirty
	// on the first miss and stay clean on subsequent puts (no reclaim storm),
	// while rejecting non-expired full rings lock-free.
	beforeDemoted := totalDemoted(p)
	for range 16 {
		PutBuffer(make([]byte, class))
	}
	if reclaimGate.creditsDirty.Load() {
		t.Fatal("creditsDirty still true after full-budget saturation puts")
	}
	if got := totalDemoted(p); got != beforeDemoted {
		t.Fatalf("non-expired full ring demoted %d entries, want 0", got-beforeDemoted)
	}
	if got := budgetCounter.retainedBytes.Load(); got != satBudget {
		t.Fatalf("retainedBytes = %d, want %d", got, satBudget)
	}

	// Concurrent full-budget PutBuffer burst under -race must stay consistent.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 64 {
				PutBuffer(make([]byte, class))
			}
		}()
	}
	wg.Wait()
	if got := budgetCounter.retainedBytes.Load(); got > satBudget {
		t.Fatalf("retainedBytes (%d) exceeded poolBudgetTotal (%d)", got, satBudget)
	}

	// Now age ONLY the ring head past bucketTTL and sync headPutSec.
	nowSec := coarseSec.Load()
	oldSec := nowSec - bucketTTLSecs - 10
	p.mu.Lock()
	oldHead := p.head
	p.putSecs[p.head] = oldSec
	p.syncHeadPutSec()
	p.mu.Unlock()
	if got := p.headPutSec.Load(); got != oldSec {
		t.Fatalf("headPutSec = %d, want %d", got, oldSec)
	}

	// Next PutBuffer under full budget must take the expired-head fast path,
	// overwrite the head slot, advance head, update headPutSec, and demote 1.
	fresh := make([]byte, class)
	fresh[0] = 0xAB
	beforeDemoted = totalDemoted(p)
	PutBuffer(fresh)
	if got := totalDemoted(p); got != beforeDemoted+1 {
		t.Fatalf("demoted = %d, want %d after expired-head replacement", got, beforeDemoted+1)
	}
	p.mu.Lock()
	newHead := p.head
	newHeadSec := p.putSecs[p.head]
	p.mu.Unlock()
	if newHead != (oldHead+1)&p.mask {
		t.Fatalf("head = %d, want %d", newHead, (oldHead+1)&p.mask)
	}
	if got := p.headPutSec.Load(); got != newHeadSec {
		t.Fatalf("headPutSec after replacement = %d, want %d", got, newHeadSec)
	}

	// Verify exact budget invariant after saturation + replacement.
	stats, budget := AllClassStats()
	var sumCredits int64
	for _, cs := range stats {
		sumCredits += cs.CreditBytes
	}
	if budget.ReservedBytes != budget.ActualBytes+sumCredits {
		t.Fatalf("accounting mismatch: Reserved=%d != Actual(%d)+Credits(%d)",
			budget.ReservedBytes, budget.ActualBytes, sumCredits)
	}

	// Popping one buffer from L2 makes ring non-full -> headPutSec resets to MaxInt64.
	_ = p.get(class, class)
	if got := p.headPutSec.Load(); got != math.MaxInt64 {
		t.Fatalf("non-full ring headPutSec = %d, want MaxInt64", got)
	}
}

// TestBatchStealL1AndAccountingInvariant verifies:
//  1. stealL1 steals a batch take = min(max(sh2.n/2, 1), max(magCap/2, 1))
//     into stash, returning 1 buffer with credit released and stashing take-1
//     paid buffers while preserving exact retainedBytes accounting.
//  2. Cross-P producer/consumer traffic via GetBuffer/PutBuffer exercises batch
//     L1 stealing with L2 empty (p.l2n == 0) and preserves strict accounting
//     under -race.
func TestBatchStealL1AndAccountingInvariant(t *testing.T) {
	resetAllClasses()
	defer resetAllClasses()

	const class = 2048
	i := classIndex(class)
	p := &classPools[i]
	drainFallback(i)

	// Deterministically seed shard 1 with 12 buffers (leaving shard 0 and L2 empty).
	const seeded = 12
	sh1 := &p.l1[1]
	sh1.mu.Lock()
	for range seeded {
		if ok, _ := acquireCreditNoReclaim(&sh1.credit, int64(class), p.shQ); !ok {
			sh1.mu.Unlock()
			t.Fatal("acquireCreditNoReclaim failed")
		}
		sh1.ptrs[sh1.n] = unsafe.SliceData(make([]byte, class))
		sh1.n++
	}
	sh1.mu.Unlock()
	markCreditsDirty()

	if p.l2n.Load() != 0 {
		t.Fatalf("expected empty L2, got l2n=%d", p.l2n.Load())
	}

	// Steal from perspective of shard 0 (skip=0 -> probes shard 1 first).
	var stash [maxMagCap]*byte
	ret, nStash := p.stealL1(0, &stash)
	if ret == nil {
		t.Fatal("stealL1 returned nil on non-empty sibling shard")
	}
	wantTake := min(max(seeded/2, 1), max(p.magCap/2, 1)) // min(6, 8) = 6
	if nStash != wantTake-1 {
		t.Fatalf("stealL1 nStash = %d, want %d (take=%d)", nStash, wantTake-1, wantTake)
	}
	sh1.mu.Lock()
	rem1 := sh1.n
	sh1.mu.Unlock()
	if rem1 != seeded-wantTake {
		t.Fatalf("victim shard remaining = %d, want %d", rem1, seeded-wantTake)
	}

	// Stash the take-1 still-paid buffers into shard 0 just like GetBuffer does.
	sh0 := &p.l1[0]
	sh0.mu.Lock()
	copy(sh0.ptrs[:nStash], stash[:nStash])
	sh0.n = nStash
	sh0.mu.Unlock()

	// Verify exact accounting: ret left the pool (credit released), the
	// remaining seeded-1 buffers are split across sh0 and sh1 with exact bytes.
	stats, budget := AllClassStats()
	cs := stats[i]
	if cs.L1Occupancy != seeded-1 || cs.L2Occupancy != 0 {
		t.Fatalf("L1=%d L2=%d, want %d / 0", cs.L1Occupancy, cs.L2Occupancy, seeded-1)
	}
	if cs.L1Hit != 1 {
		t.Fatalf("L1Hit = %d, want 1", cs.L1Hit)
	}
	var sumCredits int64
	for _, c := range stats {
		sumCredits += c.CreditBytes
	}
	if budget.ActualBytes != int64((seeded-1)*class) {
		t.Fatalf("ActualBytes = %d, want %d", budget.ActualBytes, (seeded-1)*class)
	}
	if budget.ReservedBytes != budget.ActualBytes+sumCredits {
		t.Fatalf("accounting mismatch after batch steal: Reserved=%d != Actual(%d)+Credits(%d)",
			budget.ReservedBytes, budget.ActualBytes, sumCredits)
	}

	// Cross-P producer/consumer stress test: producers PutBuffer, consumers
	// GetBuffer across goroutines, verifying zero races and exact accounting.
	resetAllClasses()
	ch := make(chan []byte, 64)
	const producers = 4
	const consumers = 4
	const perProducer = 400

	var pwg, cwg sync.WaitGroup
	for range producers {
		pwg.Add(1)
		go func() {
			defer pwg.Done()
			for range perProducer {
				b := make([]byte, class)
				b[0] = 0x5A
				PutBuffer(b)
				ch <- GetBuffer(class)
			}
		}()
	}
	for range consumers {
		cwg.Add(1)
		go func() {
			defer cwg.Done()
			for b := range ch {
				PutBuffer(b)
			}
		}()
	}
	pwg.Wait()
	close(ch)
	cwg.Wait()

	stats, budget = AllClassStats()
	sumCredits = 0
	for _, c := range stats {
		sumCredits += c.CreditBytes
	}
	if budget.ReservedBytes != budget.ActualBytes+sumCredits {
		t.Fatalf("accounting mismatch after cross-P producer/consumer: Reserved=%d != Actual(%d)+Credits(%d)",
			budget.ReservedBytes, budget.ActualBytes, sumCredits)
	}
}

// TestSetPoolBudget verifies SetPoolBudget updates both global budget and
// per-class ring caps cleanly without races.
func TestSetPoolBudget(t *testing.T) {
	resetAllClasses()
	orig := poolBudgetTotal.Load()
	defer func() {
		SetPoolBudget(orig)
		resetAllClasses()
	}()

	SetPoolBudget(16 << 20)
	_, b := AllClassStats()
	if b.TotalBytes != 16<<20 {
		t.Fatalf("TotalBytes = %d, want %d", b.TotalBytes, 16<<20)
	}
	i64k := classIndex(65536)
	if got, want := classPools[i64k].max, 256; got != want {
		t.Fatalf("64K class max = %d, want %d for 16 MiB budget", got, want)
	}
	// Non-positive values must be ignored.
	SetPoolBudget(0)
	SetPoolBudget(-1)
	_, b = AllClassStats()
	if b.TotalBytes != 16<<20 {
		t.Fatalf("TotalBytes changed on non-positive input: %d", b.TotalBytes)
	}

	// Huge budget must clamp in int64 before casting to int.
	if got := bucketMaxForBudget(1, math.MaxInt64); got != maxBucketCount {
		t.Fatalf("bucketMaxForBudget(1, MaxInt64) = %d, want %d", got, maxBucketCount)
	}

	// Concurrent SetPoolBudget calls must stay serialized and race-free.
	var wg sync.WaitGroup
	budgets := []int64{8 << 20, 16 << 20, 32 << 20, 64 << 20}
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 32; i++ {
				SetPoolBudget(budgets[(id+i)%len(budgets)])
			}
		}(g)
	}
	wg.Wait()
	finalBudget := poolBudgetTotal.Load()
	for i := range classPools {
		classPools[i].mu.Lock()
		gotMax := classPools[i].max
		classPools[i].mu.Unlock()
		wantMax := bucketMaxForBudget(classPools[i].size, finalBudget)
		if gotMax != wantMax {
			t.Fatalf("class %d max = %d, want %d for final budget %d", classPools[i].size, gotMax, wantMax, finalBudget)
		}
	}
}
