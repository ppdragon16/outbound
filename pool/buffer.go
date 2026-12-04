// https://github.com/nadoo/glider/blob/main/pkg/pool/buffer.go

package pool

import (
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

const (
	// num is the number of size classes; maxsize is the largest buffer size.
	num     = 17
	maxsize = 1 << (num - 1)

	// poolBudgetDivisor converts the memory the runtime may use into the
	// total bytes every class ring may retain together: a quarter. Ring
	// entries hold the buffers as live references, so they count against the
	// heap goal (GOGC/GOMEMLIMIT) rather than being reclaimable cheaply.
	poolBudgetDivisor = 4

	// minPoolBudget and maxPoolBudget clamp the computed budget so a tiny
	// device still gets a useful pool and a big host does not reserve an
	// unreasonable share of its memory.
	minPoolBudget = 8 << 20  // 8 MiB
	maxPoolBudget = 64 << 20 // 64 MiB

	// maxBucketCount caps the number of ring entries per size class, which
	// bounds a class's ring array (32 bytes per entry) and, with it, the
	// sweep's longest critical section: the expired prefix is dropped in one
	// pass, so the worst lock hold is this many slot clears.
	maxBucketCount = 1 << 14 // 16K entries = 512 KiB of ring array

	// smallClassSize is the largest size class served directly by sync.Pool
	// instead of the GC-surviving ring. A ring entry is 32 bytes, so for
	// buffers this small the ring's fixed overhead dwarfs the payload; a plain
	// GC-cleared sync.Pool is enough and avoids committing a ring for them.
	smallClassSize = 16

	// initialRingSize is the starting capacity of a class ring. It grows by
	// doubling on overflow (see grow) up to the byte-budget cap, so a lightly
	// used class never commits a full-size ring entry array.
	initialRingSize = 32

	// bucketTTL is how long an idle buffer may sit in a pool before a
	// background sweeper releases it, so an idle process does not hold onto
	// peak memory forever.
	bucketTTL = 3 * time.Minute

	// classWarmMinBytes is the floor for a class's warm set, expressed in
	// bytes. The actual warm set is
	//
	//	warmCount = max(classWarmMinBytes/size, ringCap/2)
	//
	// so it grows with the ring: a ring only grows when it was full of
	// entries young enough to be worth keeping (see grow), i.e. the cap
	// itself is evidence of a larger working set — the warm set follows it
	// instead of a static guess falling behind (a fixed 512KiB warm set let
	// the 16K class decay its peak-traffic buffers again once its working
	// set grew past 32 entries). Residency above the warm set decays on
	// bucketTTL. The bound on idle memory is
	//
	//	warm set (≤ classWarmMinBytes, plus half the grown ring until the
	//	warm set decays) + decay of the excess (bucketTTL + one GC), and
	//	everything decays after warmTTL of full idleness.
	//
	// A blanket fast TTL destroys low-rate reuse chains instead of saving
	// memory: the 16K class receives a GetBuffer every ~40min in production
	// (utls hand and small-record rawInput per connection), so the 3min TTL
	// demoted nearly every recycled buffer to the GC-cleared sync.Pool
	// before its next reuse — 16K HIT% sat at 71-77% while every other
	// class was above 94%, with hit rate tracking class frequency exactly.
	classWarmMinBytes = 512 << 10

	// warmTTL is the decay time for the warm set. It must comfortably exceed
	// the slowest reuse interval the warm set exists to protect (16K: ~40min
	// between GetBuffers) while still guaranteeing a fully idle class
	// releases its warm set — and the extra warm count a grown ring added —
	// eventually.
	warmTTL = time.Hour
)

// bufEntry is a pooled buffer plus the time it was returned to the pool.
type bufEntry struct {
	ptr     *byte
	putTime time.Time
}

// classPool is a bounded, GC-surviving, TTL-aware LIFO ring for one size class.
//
// Unlike sync.Pool it is not cleared by the GC, so it survives the GC pressure
// that otherwise causes an allocation spiral. The ring is a fixed buf[max]
// indexed by head/n, so slots are reused forever with no reallocation and no
// head-drift — a slice queue would abandon its front slots on every pop and
// reallocate the backing array once the drift exhausted its capacity. The ring
// is allocated lazily on first put (only for classes that are actually used),
// and the sweeper drops the expired prefix (always the head side) in one pass,
// bounded by the per-class entry cap rather than the byte budget.
//
// get pops the newest entry (LIFO) for cache locality and so a low-rate trickle
// only keeps the few most-recent buffers warm: a FIFO would rotate the trickle
// through every slot and refresh each entry's putTime, so the ring never looked
// idle and the sweeper could never release peak memory. With LIFO the deeper
// (oldest) entries age out untouched and are reclaimed by the sweeper.
type classPool struct {
	mu   sync.Mutex
	buf  []bufEntry // fixed size == cap, grown on demand (see grow)
	head int        // index of the oldest entry
	n    int        // number of live entries
	cap  int        // current ring capacity (power of two, grows toward max)
	mask int        // cap - 1
	max  int        // hard cap (bucketMax), immutable after init

	// Cumulative counters surfaced via PoolStats (see Stats). Updated with
	// atomics so they never contend with the ring mutex. Reuse efficiency is
	// the ratio of hits (ringHit+poolHit) to gets.
	gets    atomic.Uint64 // GetBuffer calls for this class (poolable sizes)
	puts    atomic.Uint64 // PutBuffer calls that pooled a buffer in this class
	ringHit atomic.Uint64 // served directly by the ring
	poolHit atomic.Uint64 // served by the sync.Pool fallback
	alloc   atomic.Uint64 // both tiers missed: served by a fresh make
	demoted atomic.Uint64 // ring entries released (sweeper or expired-head reuse in put)

	// trace records caller stacks of outstanding GetBuffer calls (see
	// EnableTrackingStack). It is inert unless tracking is enabled.
	trace traceTracker
}

var (
	pools      [num]sync.Pool // sync.Pool fallback: overflow, cleared by the GC
	classPools [num]classPool // bounded, GC-surviving primary

	// poolBudgetTotal is the total bytes all class rings may retain together,
	// derived from the memory the process may use (see computePoolBudget).
	// retainedBytes tracks the bytes currently held by the rings so admission
	// stays inside that budget even when one class is hot and the others idle.
	poolBudgetTotal int64
	retainedBytes   atomic.Int64

	// EnableTrackingStack records the caller stack of every GetBuffer and
	// offsets it on PutBuffer, so PoolStackTrace can report leaked buffers.
	// It is off by default and should only be enabled for leak diagnosis.
	EnableTrackingStack atomic.Bool
)

func init() {
	poolBudgetTotal = computePoolBudget()
	for i := range num {
		size := 1 << i
		classPools[i].max = bucketMax(size)
		classPools[i].cap = min(initialRingSize, classPools[i].max)
		classPools[i].mask = classPools[i].cap - 1
		// sync.Pool is a best-effort recycle bin only: with no New, Get returns
		// nil on a miss so GetBuffer can count a real allocation (see Alloc).
	}
	// Starts a background goroutine that periodically demotes expired buffers
	// from every class ring into the sync.Pool fallback. The ring itself drops
	// nothing here: the buffer stays reusable until the GC next clears sync.Pool,
	// at which point an idle process's peak memory is actually released.
	go func() {
		t := time.NewTicker(bucketTTL / 2)
		defer t.Stop()
		for range t.C {
			now := time.Now()
			for i := range classPools {
				classPools[i].sweepExpired(i, now)
			}
		}
	}()
}

// bucketMax returns the max number of buffers a size class may retain: the
// shared byte budget divided by the class size, clamped to maxBucketCount and
// rounded down to a power of two (the ring indexes with a mask). The real cap
// on retained memory is the shared budget checked in put; this is the per-class
// ring capacity bound.
func bucketMax(size int) int {
	m := int(poolBudgetTotal / int64(size))
	if m > maxBucketCount {
		m = maxBucketCount
	}
	if m < 1 {
		m = 1
	}
	return 1 << (bits.Len(uint(m)) - 1)
}

// computePoolBudget derives the total retained-byte budget from the memory the
// process may actually use, largest constraint first: an explicit
// DAE_BUFFER_BUDGET_MB override, then the smallest of the cgroup limit,
// GOMEMLIMIT, and the machine's RAM. A quarter of that is reserved for the
// pool, clamped to [minPoolBudget, maxPoolBudget].
func computePoolBudget() int64 {
	if v := os.Getenv("DAE_BUFFER_BUDGET_MB"); v != "" {
		if mb, err := strconv.ParseInt(v, 10, 64); err == nil && mb > 0 {
			return mb << 20
		}
	}
	lim := int64(math.MaxInt64)
	if v := debug.SetMemoryLimit(-1); v > 0 && v < lim {
		lim = v
	}
	for _, path := range []string{
		"/sys/fs/cgroup/memory.max",                   // cgroup v2
		"/sys/fs/cgroup/memory/memory.limit_in_bytes", // cgroup v1
	} {
		if m := readMemoryLimit(path); m > 0 && m < lim {
			lim = m
		}
	}
	if m := memTotal(); m > 0 && m < lim {
		lim = m
	}
	if lim == math.MaxInt64 {
		lim = maxPoolBudget * poolBudgetDivisor
	}
	b := lim / poolBudgetDivisor
	if b < minPoolBudget {
		b = minPoolBudget
	}
	if b > maxPoolBudget {
		b = maxPoolBudget
	}
	return b
}

// readMemoryLimit reads a cgroup memory limit file. "max" (v2) and the value
// used for "unlimited" (v1) both mean no limit and return 0.
func readMemoryLimit(path string) int64 {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	s := strings.TrimSpace(string(data))
	if s == "" || s == "max" {
		return 0
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 || v >= 1<<60 {
		return 0
	}
	return v
}

// memTotal returns MemTotal from /proc/meminfo, or 0 when it is unavailable.
func memTotal() int64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0
		}
		kb, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || kb <= 0 {
			return 0
		}
		return kb << 10
	}
	return 0
}

// GetBuffer gets a buffer from pool, size should in range: [1, 65536],
// otherwise, this function will call make([]byte, size) directly.
func GetBuffer(size int) []byte {
	if size >= 1 && size <= maxsize {
		i := bits.Len32(uint32(size - 1))
		class := 1 << i
		classPools[i].gets.Add(1)
		if EnableTrackingStack.Load() {
			classPools[i].trace.get(captureStack())
		}
		if class > smallClassSize {
			if b := classPools[i].get(class, size); b != nil {
				classPools[i].ringHit.Add(1)
				return b
			}
		}
		if p := pools[i].Get(); p != nil {
			classPools[i].poolHit.Add(1)
			return unsafe.Slice(p.(*byte), class)[:size]
		}
		classPools[i].alloc.Add(1)
		return make([]byte, class)[:size] // class-sized, so PutBuffer pools it back
	}
	return make([]byte, size)
}

// PutBuffer puts a buffer into pool.
func PutBuffer(buf []byte) {
	// Only power-of-2 capacities may enter a bucket: GetBuffer re-slices pooled
	// buffers to the requested size, so a non-power-of-2 cap (grown by append)
	// stored in the next bucket would panic on a later GetBuffer.
	if size := cap(buf); size >= 1 && size <= maxsize && size&(size-1) == 0 {
		i := bits.Len32(uint32(size - 1))
		class := 1 << i
		classPools[i].puts.Add(1)
		if EnableTrackingStack.Load() {
			classPools[i].trace.put(captureStack())
		}
		ptr := unsafe.SliceData(buf)
		if class <= smallClassSize {
			// Tiny class: no ring, straight to the GC-cleared pool.
			pools[i].Put(ptr)
			return
		}
		if !classPools[i].put(i, ptr) {
			// Ring full: fall back to sync.Pool. It is cleared by the GC,
			// so overflow buffers are only kept best-effort.
			pools[i].Put(ptr)
		}
	}
}

// sweepExpired releases ring entries idle past this class's TTL: residency
// above the warm set (classWarmMinBytes) decays on bucketTTL, the warm set
// itself on warmTTL.
//
// Entries are inserted in put-time order, so the expired ones always form a
// prefix of the ring. One binary search finds that prefix and the whole prefix
// is dropped in a single pass: the old fixed sweepBatch (512 entries per 90s,
// ~341/min) needed 1.5 hours to drain a full 32K ring while bucketTTL promised
// minutes, so idle memory outlived its TTL by hours. Dropping references is
// O(1) per slot (no sync.Pool handoff under the lock), and the GC frees the
// buffers, so the critical section is bounded by the per-class entry cap
// rather than by the byte budget. Called periodically by the background
// sweeper; separate method so tests can drive it with a synthetic clock.
func (p *classPool) sweepExpired(i int, now time.Time) {
	// Warm set: the byte floor, or half the current ring capacity —
	// whichever is larger (see classWarmMinBytes).
	warmCount := max(classWarmMinBytes>>i, p.cap>>1)
	p.mu.Lock()
	defer p.mu.Unlock()
	k := p.expiredPrefix(now, warmCount)
	if k == 0 {
		return
	}
	size := int64(1) << i
	if k == p.n {
		// Everything is expired: drop the ring wholesale and shrink its entry
		// array back to the initial size, so an idle class also releases the
		// array a traffic peak grew (1 MiB for a 32K ring). The buffers become
		// unreachable and the GC frees them on its next cycle.
		retainedBytes.Add(-size * int64(p.n))
		p.demoted.Add(uint64(p.n))
		p.buf = nil
		p.n, p.head = 0, 0
		p.cap = min(initialRingSize, p.max)
		p.mask = p.cap - 1
		return
	}
	for j := 0; j < k; j++ {
		p.buf[(p.head+j)&p.mask] = bufEntry{}
	}
	p.head = (p.head + k) & p.mask
	p.n -= k
	retainedBytes.Add(-size * int64(k))
	p.demoted.Add(uint64(k))
}

// expiredPrefix returns how many of the ring's oldest entries are expired.
// Entries are kept in put-time order, so expired ones always form a prefix:
// entries above the warm set expire on bucketTTL, the warm set on warmTTL, and
// the warm set is never older than the entries above it.
func (p *classPool) expiredPrefix(now time.Time, warmCount int) int {
	n := p.n
	aboveWarm := n - warmCount
	if aboveWarm < 0 {
		aboveWarm = 0
	}
	fastExpired := now.Add(-bucketTTL)
	// First entry in [0, aboveWarm) that is not past bucketTTL.
	lo, hi := 0, aboveWarm
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if p.buf[(p.head+mid)&p.mask].putTime.Before(fastExpired) {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo < aboveWarm {
		return lo
	}
	// The whole above-warm part is expired; the warm part decays on warmTTL.
	slowExpired := now.Add(-warmTTL)
	lo, hi = aboveWarm, n
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if p.buf[(p.head+mid)&p.mask].putTime.Before(slowExpired) {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo
}

// get pops the newest buffer (LIFO), or nil if the pool is empty. It
// deliberately does not check the entry's TTL: an expired buffer is still valid
// memory and get is the reuse path — reusing it is what avoids an allocation.
// Idle memory is released by the sweeper instead.
func (p *classPool) get(class, req int) []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.n == 0 {
		return nil
	}
	idx := (p.head + p.n - 1) & p.mask
	ptr := p.buf[idx].ptr
	p.buf[idx] = bufEntry{}
	p.n--
	retainedBytes.Add(-int64(class))
	return unsafe.Slice(ptr, class)[:req]
}

// put appends ptr to the ring unless it is full or the shared byte budget is
// exhausted. It reports whether the buffer was accepted (false means the caller
// should fall back to sync.Pool). When the ring is full it reuses the head slot
// only if that entry has already expired — entries are inserted in time order
// so the head is the oldest, and if it is not expired then nothing is. Bulk
// expiry is the sweeper's job; put evicts at most one entry to keep the hot
// path O(1). Buffers are counted into retainedBytes on admission and out again
// on get/sweep, so the budget bounds all classes together.
func (p *classPool) put(i int, ptr *byte) bool {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.buf == nil {
		p.buf = make([]bufEntry, p.cap)
	}
	size := 1 << i
	if p.n == p.cap {
		if now.Sub(p.buf[p.head].putTime) > bucketTTL {
			// Reuse the expired head slot (no growth needed). The expired
			// buffer it replaces is dropped; the GC frees it on its next cycle.
			// No sync.Pool handoff runs inside the lock, and demoted stays an
			// exact count of ring evictions.
			p.demoted.Add(1)
			p.buf[p.head] = bufEntry{ptr: ptr, putTime: now}
			p.head = (p.head + 1) & p.mask
			return true
		}
		// Ring full and head fresh: grow only while the shared byte budget
		// allows it, else overflow to the GC-cleared fallback.
		if p.cap >= p.max || retainedBytes.Load()+int64(size) > poolBudgetTotal {
			return false
		}
		p.grow()
	}
	if retainedBytes.Load()+int64(size) > poolBudgetTotal {
		return false
	}
	p.buf[(p.head+p.n)&p.mask] = bufEntry{ptr: ptr, putTime: now}
	p.n++
	retainedBytes.Add(int64(size))
	return true
}

// grow doubles the ring capacity (up to max), re-lining the live entries so
// head becomes 0. Callers hold p.mu.
func (p *classPool) grow() {
	newCap := min(p.cap*2, p.max)
	buf := make([]bufEntry, newCap)
	for i := 0; i < p.n; i++ {
		buf[i] = p.buf[(p.head+i)&p.mask]
	}
	p.buf = buf
	p.head = 0
	p.mask = newCap - 1
	p.cap = newCap
}

// Stats is a per-class snapshot filled by PoolStats into a StatsSnapshot. The
// counters are
// cumulative since process start; Occupancy and Max describe the ring's current
// fill. Reuse efficiency is a rate, so it is derived from the counters (see
// HitRate and RingHitRate) rather than stored.
type Stats struct {
	Gets      uint64 // GetBuffer calls for this class (poolable sizes)
	Puts      uint64 // PutBuffer calls that pooled a buffer in this class
	RingHit   uint64 // served directly by the ring
	PoolHit   uint64 // served by the sync.Pool fallback
	Alloc     uint64 // both tiers missed: served by a fresh make
	Demoted   uint64 // ring entries released by the sweeper or expired-head reuse
	Occupancy int    // live buffers currently held by the ring
	Max       int    // current ring capacity (grows from initialRingSize)
}

// HitRate is the overall reuse efficiency: the fraction of GetBuffer calls
// served by a pooled buffer instead of a fresh allocation.
func (s Stats) HitRate() float64 {
	if s.Gets == 0 {
		return 0
	}
	return float64(s.Gets-s.Alloc) / float64(s.Gets)
}

// RingHitRate is the fraction of GetBuffer calls served by the GC-surviving
// ring specifically — the tier that keeps reuse alive under GC pressure.
func (s Stats) RingHitRate() float64 {
	if s.Gets == 0 {
		return 0
	}
	return float64(s.RingHit) / float64(s.Gets)
}

// StatsSnapshot is a fixed-size array of per-class Stats, indexed by class
// index (1 << i). PoolStats fills it in place so callers can reuse a single
// snapshot across samples without reallocating.
type StatsSnapshot [num]Stats

// PoolStats fills dst with a snapshot of every class pool's counters and
// occupancy. The caller owns dst and may reuse it across samples to avoid
// allocating on every read.
func PoolStats(dst *StatsSnapshot) {
	for i := range classPools {
		dst[i] = classPools[i].stats()
	}
}

// stats snapshots one class pool. Occupancy is read under the ring mutex so it
// is consistent; max is immutable after init; the counters are atomic loads.
func (p *classPool) stats() Stats {
	p.mu.Lock()
	n := p.n
	c := p.cap
	p.mu.Unlock()
	return Stats{
		Gets:      p.gets.Load(),
		Puts:      p.puts.Load(),
		RingHit:   p.ringHit.Load(),
		PoolHit:   p.poolHit.Load(),
		Alloc:     p.alloc.Load(),
		Demoted:   p.demoted.Load(),
		Occupancy: n,
		Max:       c,
	}
}

// StackTraceEntry is one caller stack recorded for a GetBuffer or PutBuffer,
// with its count.
type StackTraceEntry struct {
	Stack string
	Count int
}

// traceTracker records the caller stacks of GetBuffer and PutBuffer calls for
// one size class, each counted independently. A leaked buffer shows up as a get
// stack with a higher count than the matching put stack.
type traceTracker struct {
	mu        sync.Mutex
	getTraces map[string]int
	putTraces map[string]int
}

func (t *traceTracker) get(stack string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.getTraces == nil {
		t.getTraces = make(map[string]int)
	}
	t.getTraces[stack]++
}

func (t *traceTracker) put(stack string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.putTraces == nil {
		t.putTraces = make(map[string]int)
	}
	t.putTraces[stack]++
}

func (t *traceTracker) snapshot() (gets, puts []StackTraceEntry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	gets = make([]StackTraceEntry, 0, len(t.getTraces))
	for stack, count := range t.getTraces {
		gets = append(gets, StackTraceEntry{Stack: stack, Count: count})
	}
	sort.Slice(gets, func(i, j int) bool { return gets[i].Count > gets[j].Count })
	puts = make([]StackTraceEntry, 0, len(t.putTraces))
	for stack, count := range t.putTraces {
		puts = append(puts, StackTraceEntry{Stack: stack, Count: count})
	}
	sort.Slice(puts, func(i, j int) bool { return puts[i].Count > puts[j].Count })
	return gets, puts
}

// captureStack returns the caller stack with one frame per line, skipping
// runtime frames and the pool's own frames so it starts at the caller.
func captureStack() string {
	var pcs [16]uintptr
	n := runtime.Callers(3, pcs[:])
	frames := runtime.CallersFrames(pcs[:n])
	var sb strings.Builder
	depth := 0
	for {
		frame, more := frames.Next()
		if strings.HasPrefix(frame.Function, "runtime.") {
			if !more {
				break
			}
			continue
		}
		if depth > 0 {
			sb.WriteByte('\n')
		}
		sb.WriteString(shortFile(frame.File))
		sb.WriteString(":")
		sb.WriteString(strconv.Itoa(frame.Line))
		depth++
		if depth >= 5 || !more {
			break
		}
	}
	return sb.String()
}

// shortFile renders a frame's file path as its last two components
// (dir/file.go) so a module-cache path like
// "github.com/.../outbound@v0.0.0-.../protocol/anytls/session.go" becomes
// "anytls/session.go".
func shortFile(f string) string {
	base := filepath.Base(f)
	dir := filepath.Base(filepath.Dir(f))
	if dir == "." || dir == "/" || dir == "" {
		return base
	}
	return dir + "/" + base
}

// PoolStackTrace reports the GetBuffer and PutBuffer caller stacks for one
// size class, as two lists each sorted by count descending. class is the class
// size (1, 2, 4, ... 65536), e.g. 1024 for the 1K bucket. Both are empty unless
// EnableTrackingStack was set while the buffers were acquired.
func PoolStackTrace(class int) (gets, puts []StackTraceEntry) {
	if class < 1 || class > maxsize {
		return nil, nil
	}
	i := bits.Len32(uint32(class - 1))
	return classPools[i].trace.snapshot()
}
