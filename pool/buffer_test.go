package pool

import (
	"fmt"
	"math/bits"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func classIndex(size int) int { return bits.Len32(uint32(size - 1)) }

// resetClass empties a class pool and shrinks its ring back to the initial
// size, so tests start from a clean slate.
func resetClass(i int) {
	p := &classPools[i]
	p.mu.Lock()
	p.buf = nil
	p.head = 0
	p.n = 0
	p.cap = min(initialRingSize, p.max)
	p.mask = p.cap - 1
	p.shrinkStreak = 0
	p.gets.Store(0)
	p.puts.Store(0)
	p.mu.Unlock()
	// Dropped ring entries release their budget on get/sweep; the tests clear
	// the ring directly, so reset the shared accounting with it.
	retainedBytes.Store(0)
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

	// Hold distinct buffers so PutBuffer cannot just recycle the same one.
	bufs := make([][]byte, p.max+10)
	for n := range bufs {
		bufs[n] = make([]byte, class)
	}
	for _, b := range bufs {
		PutBuffer(b)
	}
	if got := p.n; got != p.max {
		t.Fatalf("class pool held %d buffers, want %d", got, p.max)
	}
	resetClass(i)
}

// TestClassPoolLIFO verifies buffers are returned in most-recent-first order.
func TestClassPoolLIFO(t *testing.T) {
	const class = 2048
	i := classIndex(class)
	resetClass(i)

	a, b := GetBuffer(class), GetBuffer(class)
	a[0], b[0] = 'a', 'b'
	PutBuffer(a)
	PutBuffer(b)

	if got := GetBuffer(class); got[0] != 'b' {
		t.Fatalf("LIFO: first buffer byte = %q, want 'b'", got[0])
	}
	if got := GetBuffer(class); got[0] != 'a' {
		t.Fatalf("LIFO: second buffer byte = %q, want 'a'", got[0])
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

	PutBuffer(make([]byte, class))
	p := &classPools[i]
	p.mu.Lock()
	if p.n != 1 {
		p.mu.Unlock()
		t.Fatalf("expected 1 buffered entry, got %d", p.n)
	}
	p.buf[p.head].putTime = time.Now().Add(-2 * bucketTTL)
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
		PutBuffer(make([]byte, class))
	}
	if p.n != p.max {
		t.Fatalf("ring not full: n=%d max=%d", p.n, p.max)
	}

	p.mu.Lock()
	oldHead := p.head
	p.buf[p.head].putTime = time.Now().Add(-2 * bucketTTL)
	p.mu.Unlock()

	before := p.demoted.Load()
	PutBuffer(make([]byte, class))
	if p.n != p.max {
		t.Fatalf("ring size changed after put: n=%d want %d", p.n, p.max)
	}
	if p.head != (oldHead+1)&p.mask {
		t.Fatalf("head did not advance past the expired slot: got %d want %d", p.head, (oldHead+1)&p.mask)
	}
	if p.demoted.Load() != before+1 {
		t.Fatalf("demoted = %d, want %d after expired-head reuse", p.demoted.Load(), before+1)
	}
	resetClass(i)
}

// TestGetBufferClassSized verifies a non-power-of-2 request still gets a
// class-sized (power-of-2) buffer that PutBuffer pools back.
func TestGetBufferClassSized(t *testing.T) {
	i := classIndex(2048)
	resetClass(i)

	b := GetBuffer(1500)
	if cap(b) != 2048 {
		t.Fatalf("GetBuffer(1500) cap = %d, want 2048 (class size)", cap(b))
	}
	PutBuffer(b)
	if classPools[i].n == 0 {
		t.Fatal("GetBuffer(1500) buffer was not pooled into the 2048 bucket")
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
	b := GetBuffer(class)
	PutBuffer(b)
	p := &classPools[i]
	if p.buf == nil || len(p.buf) != p.cap {
		t.Fatalf("ring not allocated on first put: len(buf)=%d, cap=%d", len(p.buf), p.cap)
	}

	for range 1000 {
		got := GetBuffer(class)
		got[0] = 'x'
		PutBuffer(got)
	}
	if len(p.buf) != p.cap {
		t.Fatalf("ring backing array changed size after churn: len(buf)=%d, cap=%d", len(p.buf), p.cap)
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
		PutBuffer(make([]byte, class))
	}
	var snap StatsSnapshot
	PoolStats(&snap)
	s := snap[i]
	if s.Occupancy != 3 || s.Max != p.cap {
		t.Fatalf("Occupancy=%d Max=%d, want 3 / %d", s.Occupancy, s.Max, p.cap)
	}
	resetClass(i)
}

// TestPoolStatsHitRate verifies a ring hit increments Gets and RingHit but not
// Alloc — the counters behind HitRate/RingHitRate.
func TestPoolStatsHitRate(t *testing.T) {
	const class = 2048
	i := classIndex(class)
	resetClass(i)

	var snap StatsSnapshot
	PoolStats(&snap)
	before := snap[i]
	PutBuffer(make([]byte, class)) // ring now holds one buffer
	GetBuffer(class)               // served from the ring
	PoolStats(&snap)
	after := snap[i]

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

// TestGetBufferAllocOnColdMiss verifies a cold miss (empty ring and empty
// sync.Pool) increments Alloc and returns a class-sized buffer. This guards
// against the regression where sync.Pool.New made Get never return nil, so the
// alloc counter was unreachable and always zero.
func TestGetBufferAllocOnColdMiss(t *testing.T) {
	const class = 2048
	i := classIndex(class)
	resetClass(i)
	for pools[i].Get() != nil { // drain the sync.Pool fallback
	}

	var snap StatsSnapshot
	PoolStats(&snap)
	before := snap[i].Alloc
	b := GetBuffer(class)
	PoolStats(&snap)
	after := snap[i].Alloc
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
	if classPools[i].buf != nil {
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
		PutBuffer(make([]byte, class))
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
		PutBuffer(make([]byte, class))
	}

	now := time.Now()
	p.mu.Lock()
	for j := 0; j < p.n; j++ {
		p.buf[(p.head+j)&p.mask].putTime = now.Add(-2 * bucketTTL) // past the fast clock
	}
	p.mu.Unlock()

	p.sweepExpired(i, now)
	if p.n != warmCount {
		t.Fatalf("warm set n = %d, want %d (fast clock keeps off the warm set)", p.n, warmCount)
	}

	// However old the warm set gets, it still has no time-based expiry.
	p.mu.Lock()
	for j := 0; j < p.n; j++ {
		p.buf[(p.head+j)&p.mask].putTime = now.Add(-1 << 20 * time.Hour)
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
		PutBuffer(make([]byte, class))
	}
	warmCount := floorCount

	now := time.Now()
	p.mu.Lock()
	for j := 0; j < p.n; j++ {
		p.buf[(p.head+j)&p.mask].putTime = now.Add(-2 * bucketTTL)
	}
	p.mu.Unlock()

	// demoted is a per-class cumulative counter (resetClass does not clear
	// it), so assert on the delta like TestClassPoolPutReusesExpiredHead.
	before := p.demoted.Load()
	p.sweepExpired(i, now)
	if p.n != warmCount {
		t.Fatalf("above-warm excess not decayed: n=%d, want %d", p.n, warmCount)
	}
	if got := p.demoted.Load() - before; got != uint64(extra) {
		t.Fatalf("demoted delta = %d, want %d", got, extra)
	}
	// The ring never grew (12 puts fit the initial ring), so there is nothing
	// to shrink and the first sweep only arms the streak.
	if p.cap != initialRingSize {
		t.Fatalf("cap = %d, want %d", p.cap, initialRingSize)
	}
}

// TestSweeperWarmCountTracksRingGrowth pins the dynamic half of the warm set:
// a class whose ring grew (32 -> 64 -> 128 on the way to 100 buffers) keeps a
// quarter of the grown capacity warm, because the growth itself is evidence of
// a larger working set.
func TestSweeperWarmCountTracksRingGrowth(t *testing.T) {
	const class = 16384
	i := classIndex(class)
	resetClass(i)
	defer resetClass(i)

	const count = 100 // grows the ring 32 -> 64 -> 128
	for range count {
		PutBuffer(make([]byte, class))
	}
	p := &classPools[i]
	if p.cap != 128 {
		t.Fatalf("ring cap = %d, want 128 after growth", p.cap)
	}

	now := time.Now()
	p.mu.Lock()
	for j := 0; j < p.n; j++ {
		p.buf[(p.head+j)&p.mask].putTime = now.Add(-2 * bucketTTL)
	}
	p.mu.Unlock()

	// warmCount = 128KiB/16KiB = 8 entries; everything above it decays.
	before := p.demoted.Load()
	p.sweepExpired(i, now)
	if p.n != 8 {
		t.Fatalf("n = %d, want 8 (warm floor)", p.n)
	}
	if got := p.demoted.Load() - before; got != uint64(count-8) {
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
		PutBuffer(make([]byte, class))
	}
	warmCount := p.cap >> warmCapShift

	now := time.Now()
	p.mu.Lock()
	for j := 0; j < p.n; j++ {
		p.buf[(p.head+j)&p.mask].putTime = now.Add(-2 * bucketTTL)
	}
	p.mu.Unlock()

	// Sweep 1: the above-warm excess decays, occupancy lands on the warm set,
	// which arms the shrink streak but does not halve yet.
	before := p.demoted.Load()
	p.sweepExpired(i, now)
	if p.n != warmCount || p.cap != 2048 {
		t.Fatalf("after sweep 1: n=%d cap=%d, want %d/2048", p.n, p.cap, warmCount)
	}
	if got := p.demoted.Load() - before; got != uint64(count-warmCount) {
		t.Fatalf("sweep 1 demoted = %d, want %d", got, count-warmCount)
	}

	// Sweeps 2..shrinkAfterSweeps-1: the streak grows but the ring is intact.
	for k := 1; k < shrinkAfterSweeps-1; k++ {
		p.sweepExpired(i, now)
	}
	if p.cap != 2048 || p.n != warmCount {
		t.Fatalf("before the last streak sweep: n=%d cap=%d, want %d/2048", p.n, p.cap, warmCount)
	}

	// Final sweep: the ring halves around the newest half of the warm set.
	before = p.demoted.Load()
	p.sweepExpired(i, now)
	keep := warmCount / 2
	if p.cap != 1024 || p.n != keep {
		t.Fatalf("after shrink: n=%d cap=%d, want %d/1024", p.n, p.cap, keep)
	}
	if got := p.demoted.Load() - before; got != uint64(warmCount-keep) {
		t.Fatalf("shrink demoted = %d, want %d", got, warmCount-keep)
	}
	// The kept tail must still be in put-time order.
	p.mu.Lock()
	for j := 1; j < p.n; j++ {
		if p.buf[(p.head+j-1)&p.mask].putTime.After(p.buf[(p.head+j)&p.mask].putTime) {
			p.mu.Unlock()
			t.Fatal("shrink broke put-time order")
		}
	}
	// The detach list was sized for the larger ring; a shrink drops it so the
	// pointers of the peak are not retained.
	if p.scratch != nil {
		p.mu.Unlock()
		t.Fatalf("scratch retained after shrink: cap=%d", cap(p.scratch))
	}
	p.mu.Unlock()
}

// TestSweeperClearsMoreThanOldBatchInOnePass verifies the above-warm excess
// (2016 entries here, four times the old sweepBatch) decays in a single sweep
// while the warm set survives.
func TestSweeperClearsMoreThanOldBatchInOnePass(t *testing.T) {
	const class = 2048
	i := classIndex(class)
	resetClass(i)
	defer resetClass(i)

	p := &classPools[i]
	const count = 2048
	for range count {
		PutBuffer(make([]byte, class))
	}
	warmCount := p.cap >> warmCapShift

	now := time.Now()
	p.mu.Lock()
	for j := 0; j < p.n; j++ {
		p.buf[(p.head+j)&p.mask].putTime = now.Add(-2 * bucketTTL)
	}
	p.mu.Unlock()

	before := p.demoted.Load()
	p.sweepExpired(i, now)
	if p.n != warmCount {
		t.Fatalf("ring occupancy = %d, want %d (warm set)", p.n, warmCount)
	}
	if got := p.demoted.Load() - before; got != uint64(count-warmCount) {
		t.Fatalf("demoted delta = %d, want %d (one pass, no batch cap)", got, count-warmCount)
	}
}

// noGC disables the automatic GC for the rest of the test and flushes the pools
// once: sync.Pool items are cleared by a GC cycle, so a demote assertion would
// otherwise race with a cycle that is already in flight.
func noGC(t *testing.T) {
	t.Helper()
	prev := debug.SetGCPercent(-1)
	t.Cleanup(func() { debug.SetGCPercent(prev) })
	runtime.GC()
}

// drainFallback empties a class's sync.Pool fallback and returns how many
// buffers it held, so a test can tell whether a demote actually reached it.
func drainFallback(i int) int {
	n := 0
	for pools[i].Get() != nil {
		n++
	}
	return n
}

// TestSweepDemotesPrefixToFallback verifies the above-warm excess leaves the
// ring and is handed to sync.Pool (the "demoted" meaning), while the warm set
// survives the fast clock.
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
		PutBuffer(make([]byte, class))
	}
	if p.n != count || p.cap != 1024 {
		t.Fatalf("ring n=%d cap=%d, want %d/1024", p.n, p.cap, count)
	}
	warmCount := p.cap >> warmCapShift
	aboveWarm := p.n - warmCount // 88

	now := time.Now()
	p.mu.Lock()
	for j := 0; j < p.n; j++ {
		idx := (p.head + j) & p.mask
		if j < aboveWarm {
			p.buf[idx].putTime = now.Add(-2 * bucketTTL) // past the fast clock
		} else {
			p.buf[idx].putTime = now // warm set: only the slow clock
		}
	}
	p.mu.Unlock()

	before := p.demoted.Load()
	retainedBefore := retainedBytes.Load()
	p.sweepExpired(i, now)

	if got := p.demoted.Load() - before; got != uint64(aboveWarm) {
		t.Fatalf("demoted delta = %d, want %d", got, aboveWarm)
	}
	if p.n != warmCount {
		t.Fatalf("ring n = %d, want %d (warm set kept)", p.n, warmCount)
	}
	if got := retainedBefore - retainedBytes.Load(); got != int64(aboveWarm*class) {
		t.Fatalf("retained released = %d, want %d", got, aboveWarm*class)
	}
	if got := drainFallback(i); raceDetector && got == 0 {
		t.Fatal("no demoted buffer reached sync.Pool")
	} else if !raceDetector && got != aboveWarm {
		t.Fatalf("sync.Pool received %d buffers, want %d", got, aboveWarm)
	}
	// The ring slots the prefix occupied must be cleared.
	for j := 0; j < aboveWarm; j++ {
		if p.buf[(p.head-j-1+p.cap)&p.mask].ptr != nil {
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
		PutBuffer(make([]byte, class))
	}

	now := time.Now()
	p.mu.Lock()
	for j := 0; j < p.n; j++ {
		p.buf[(p.head+j)&p.mask].putTime = now.Add(-2 * bucketTTL)
	}
	p.mu.Unlock()

	// Sweep 1 decays to the warm set and arms the shrink streak.
	p.sweepExpired(i, now)
	if p.n != 64 || p.cap != 1024 {
		t.Fatalf("after sweep 1: n=%d cap=%d, want 64/1024", p.n, p.cap)
	}
	// The remaining streak sweeps shrink: keep the newest 32, demote 32.
	before := p.demoted.Load()
	for k := 1; k < shrinkAfterSweeps; k++ {
		p.sweepExpired(i, now)
	}
	if p.n != 32 || p.cap != 512 {
		t.Fatalf("after shrink: n=%d cap=%d, want 32/512", p.n, p.cap)
	}
	if got := p.demoted.Load() - before; got != 32 {
		t.Fatalf("shrink demoted = %d, want 32", got)
	}
	want := 536 + 32 // sweep 1 expired 536, the shrink sweep demoted 32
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
		PutBuffer(make([]byte, class))
	}
	p.mu.Lock()
	p.buf[p.head].putTime = time.Now().Add(-2 * bucketTTL)
	p.mu.Unlock()

	before := p.demoted.Load()
	PutBuffer(make([]byte, class))
	if got := p.demoted.Load() - before; got != 1 {
		t.Fatalf("demoted delta = %d, want 1", got)
	}
	// sync.Pool itself is only counted off -race: the race build drops one in
	// four Put calls on the floor by design.
	if !raceDetector {
		if got := drainFallback(i); got != 1 {
			t.Fatalf("sync.Pool received %d buffers, want 1", got)
		}
	}
}

// BenchmarkSweepExpiredAboveWarm measures one sweep when the whole above-warm
// region is expired: the ring keeps the warm set (a quarter of the capacity)
// and the rest is demoted to sync.Pool after the lock is released.
func BenchmarkSweepExpiredAboveWarm(b *testing.B) {
	const class = 2048
	i := classIndex(class)
	p := &classPools[i]
	var one byte
	old := time.Now().Add(-2 * bucketTTL)
	ring := make([]bufEntry, maxBucketCount)
	for j := range ring {
		ring[j] = bufEntry{ptr: &one, putTime: old}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for k := 0; k < b.N; k++ {
		// The ring is reset directly (not refilled through PutBuffer) so the
		// sweep itself is what the benchmark times; run it with -benchtime=100x,
		// the per-iteration setup is O(entries).
		p.mu.Lock()
		p.buf, p.head, p.n, p.cap, p.mask = ring, 0, len(ring), len(ring), len(ring)-1
		p.shrinkStreak = 0
		p.mu.Unlock()
		b.StartTimer()
		p.sweepExpired(i, time.Now())
		b.StopTimer()
		drainFallback(i)
	}
}

// BenchmarkSweepExpiredHalfRing measures a partial sweep: the oldest half is
// past bucketTTL and the newest half is the warm set, so the lock clears and
// copies one slot per dropped entry.
func BenchmarkSweepExpiredHalfRing(b *testing.B) {
	const class = 2048
	i := classIndex(class)
	p := &classPools[i]
	var one byte
	now := time.Now()
	old := now.Add(-2 * bucketTTL)
	ring := make([]bufEntry, maxBucketCount)
	for j := range ring {
		if j < maxBucketCount/2 {
			ring[j] = bufEntry{ptr: &one, putTime: old}
		} else {
			ring[j] = bufEntry{ptr: &one, putTime: now} // inside the warm set
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for k := 0; k < b.N; k++ {
		p.mu.Lock()
		p.buf, p.head, p.n, p.cap, p.mask = ring, 0, len(ring), len(ring), len(ring)-1
		p.shrinkStreak = 0
		p.mu.Unlock()
		b.StartTimer()
		p.sweepExpired(i, time.Now())
		b.StopTimer()
		drainFallback(i)
	}
}

// BenchmarkSweepLockHold measures the sweep's critical section (the only part
// a concurrent GetBuffer/PutBuffer can wait on; demotion runs after the lock is
// released). It is the stall bound for a caller that arrives inside the window.
func BenchmarkSweepLockHold(b *testing.B) {
	const class = 2048
	i := classIndex(class)
	p := &classPools[i]
	var one byte
	now := time.Now()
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
				p.buf = make([]bufEntry, ringSize)
				p.head, p.n, p.cap, p.mask = 0, ringSize, ringSize, ringSize-1
				p.shrinkStreak = 0
				for j := range p.buf {
					p.buf[j] = bufEntry{ptr: &one, putTime: now.Add(-2 * bucketTTL)}
				}
				p.mu.Unlock()
				retainedBytes.Store(0)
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

// TestShrinkReachableAfterBurst pins the regression this design fixes: with a
// capacity-sized warm set, occupancy bottomed out exactly on the shrink line
// (cap/4) and an idle ring never shrank. With the fixed 64KiB floor the above-
// warm excess decays to a few entries and the ring halves repeatedly down to
// the initial size.
func TestShrinkReachableAfterBurst(t *testing.T) {
	const class = 2048
	i := classIndex(class)
	resetClass(i)
	defer resetClass(i)

	p := &classPools[i]
	for range 2048 {
		PutBuffer(make([]byte, class))
	}
	now := time.Now()
	p.mu.Lock()
	for j := 0; j < p.n; j++ {
		p.buf[(p.head+j)&p.mask].putTime = now.Add(-2 * bucketTTL)
	}
	p.mu.Unlock()

	// No traffic at all: every shrinkAfterSweeps sweeps halve the ring.
	// 2048 -> 32 needs six halvings.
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
		PutBuffer(make([]byte, class))
	}
	now := time.Now()
	// Everything is fresh: nothing is above the warm clock yet.
	p.mu.Lock()
	for j := 0; j < p.n; j++ {
		p.buf[(p.head+j)&p.mask].putTime = now
	}
	p.mu.Unlock()

	for k := 0; k < 6; k++ {
		p.sweepExpired(i, now)
	}
	if p.cap != 2048 || p.n != 2048 {
		t.Fatalf("fresh ring shrank: n=%d cap=%d, want 2048/2048", p.n, p.cap)
	}
}

// TestShrinkWaitsForHeldBuffers pins the long-lived-connection case: a class
// whose ring was drained by buffers a caller still holds (high gets-minus-puts)
// must not shrink, because the buffers will come back and need room. Once they
// are returned and the ring's excess decays, shrink proceeds normally.
func TestShrinkWaitsForHeldBuffers(t *testing.T) {
	const class = 2048
	i := classIndex(class)
	resetClass(i)
	defer resetClass(i)

	p := &classPools[i]
	// Fill the ring through paired get/put calls, as a real workload does, so
	// gets and puts stay balanced while the ring grows.
	const count = 600
	// Take a batch and return it as a batch: this fills the ring and leaves
	// gets and puts balanced (no outstanding buffers).
	batch := make([][]byte, count)
	for k := range batch {
		batch[k] = GetBuffer(class)
	}
	for _, b := range batch {
		PutBuffer(b)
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

	// Return them: the ring refills and the live set is the occupancy again.
	for _, b := range held {
		PutBuffer(b)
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
	p.mu.Lock()
	for j := 0; j < p.n; j++ {
		p.buf[(p.head+j)&p.mask].putTime = now.Add(-2 * bucketTTL)
	}
	p.mu.Unlock()
	for k := 0; k < shrinkAfterSweeps; k++ {
		p.sweepExpired(i, now)
	}
	if p.cap != 512 {
		t.Fatalf("cap = %d, want 512 after the held buffers are no longer live", p.cap)
	}
}

// TestAbandonBufferSettlesAccounting pins the deliberate-drop path: the get is
// balanced for accounting purposes, nothing is recycled, and a non-poolable
// cap is ignored.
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
	if got := snap[i].Abandoned; got != 1 {
		t.Fatalf("Abandoned = %d, want 1", got)
	}
	if got := snap[i].Puts; got != 0 {
		t.Fatalf("Puts = %d, want 0 (abandon must not count as a put)", got)
	}
	if got := snap[i].Occupancy; got != 0 {
		t.Fatalf("Occupancy = %d, want 0 (abandon must not recycle)", got)
	}
	// The abandoned buffer is still referenced by b, so the pool cannot hand
	// the same array out again.
	b2 := GetBuffer(class)
	if &b2[0] == &b[0] {
		t.Fatal("abandoned buffer was recycled")
	}
	PutBuffer(b2)

	// A non-power-of-2 cap cannot be attributed to a class and is ignored.
	before := snap[i].Abandoned
	AbandonBuffer(make([]byte, 3000))
	PoolStats(&snap)
	if got := snap[i].Abandoned; got != before {
		t.Fatalf("Abandoned = %d after a non-poolable cap, want %d", got, before)
	}
}
