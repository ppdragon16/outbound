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

	"golang.org/x/sys/cpu"
)

const (
	// num is the number of power-of-2 snapshot slots (1..65536) preserved in
	// StatsSnapshot for API compatibility with callers that index by 1<<i.
	num = 17

	// numClasses is the total number of internal size classes: 13 power-of-2
	// classes up to 4 KiB plus 11 classes above 4 KiB (including half-steps
	// 6K, 12K, 20K, 24K, 40K, 48K, 72K).
	numClasses = 24
	maxsize    = 73728 // 72 KiB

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
	// bounds a class's ring array and, with it, the sweep's longest critical
	// section: the expired prefix is dropped in one pass, so the worst lock
	// hold is this many slot clears.
	maxBucketCount = 1 << 14 // 16K entries

	// smallClassSize is the largest size class served directly by sync.Pool
	// instead of the L1 magazine + GC-surviving ring.
	smallClassSize = 16

	// initialRingSize is the starting capacity of a class ring. It grows by
	// doubling on overflow (see grow) up to the byte-budget cap, so a lightly
	// used class never commits a full-size ring entry array.
	initialRingSize = 32

	// bucketTTL is how long an entry above a class's warm set may sit in the
	// ring before the sweeper demotes it, so a burst's excess does not stay
	// resident beyond a few minutes.
	bucketTTL     = 3 * time.Minute
	bucketTTLSecs = int64(bucketTTL / time.Second)

	// warmCapShift places the warm set: entries newer than cap/2^warmCapShift
	// are protected from bucketTTL, everything older decays after three
	// minutes.
	warmCapShift = 4

	// shrinkAfterSweeps is how many consecutive sweeps a class must spend at
	// or below a quarter of its capacity before the ring is halved.
	shrinkAfterSweeps = 3

	// maxMagCap is the maximum per-P L1 magazine capacity.
	maxMagCap = 16

	// numL1Shards is the maximum number of fixed, GC-surviving L1 shards per
	// class (and matching cache-line-padded stat counter shards). Active shards
	// are scaled to min(numL1Shards, max(2, GOMAXPROCS)).
	numL1Shards   = 8
	numStatShards = numL1Shards
)

// classSizes maps internal class index [0..numClasses-1] to exact buffer capacity.
// Notice 576 is intentionally absent (512 < 576 < 1024) so external pools with
// cap=576 never collide with PutBuffer.
var classSizes = [numClasses]int{
	1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, // 0..12
	6144,  // 13: 6 KiB
	8192,  // 14: 8 KiB
	12288, // 15: 12 KiB
	16384, // 16: 16 KiB
	20480, // 17: 20 KiB
	24576, // 18: 24 KiB
	32768, // 19: 32 KiB
	40960, // 20: 40 KiB
	49152, // 21: 48 KiB
	65536, // 22: 64 KiB
	73728, // 23: 72 KiB
}

// bigClassLUT maps (size-1)>>11 for 4096 < size <= 73728 to class index [13..23].
// Fits in a single 64-byte cache line.
var bigClassLUT = [36]uint8{
	0, 0, // 0..4096 handled by bits.Len32 fast path
	13,         // 4097..6144  -> 6K
	14,         // 6145..8192  -> 8K
	15, 15,     // 8193..12288 -> 12K
	16, 16,     // 12289..16384 -> 16K
	17, 17,     // 16385..20480 -> 20K
	18, 18,     // 20481..24576 -> 24K
	19, 19, 19, 19, // 24577..32768 -> 32K
	20, 20, 20, 20, // 32769..40960 -> 40K
	21, 21, 21, 21, // 40961..49152 -> 48K
	22, 22, 22, 22, 22, 22, 22, 22, // 49153..65536 -> 64K
	23, 23, 23, 23, // 65537..73728 -> 72K
}

// statsSlot maps internal class index [0..numClasses-1] to StatsSnapshot slot [0..16].
var statsSlot = [numClasses]uint8{
	0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
	13, 13, // 6K, 8K -> 8K slot (1<<13)
	14, 14, // 12K, 16K -> 16K slot (1<<14)
	15, 15, 15, // 20K, 24K, 32K -> 32K slot (1<<15)
	16, 16, 16, 16, // 40K, 48K, 64K, 72K -> 64K slot (1<<16)
}

// isPrimarySlot reports whether internal class i is the exact power-of-2 class
// for its StatsSnapshot slot.
var isPrimarySlot = [numClasses]bool{
	true, true, true, true, true, true, true, true, true, true, true, true, true,
	false, true, // 6K, 8K
	false, true, // 12K, 16K
	false, false, true, // 20K, 24K, 32K
	false, false, true, false, // 40K, 48K, 64K, 72K
}

// sizeToClass returns the internal class index for 1 <= size <= maxsize.
func sizeToClass(size int) int {
	if size <= 4096 {
		return bits.Len32(uint32(size - 1))
	}
	return int(bigClassLUT[(size-1)>>11])
}

// exactClassIndex returns the internal class index if c is an exact size class,
// or -1 otherwise.
func exactClassIndex(c int) int {
	if c < 1 || c > maxsize {
		return -1
	}
	if c <= 4096 {
		if c&(c-1) != 0 {
			return -1
		}
		return bits.Len32(uint32(c - 1))
	}
	i := int(bigClassLUT[(c-1)>>11])
	if classSizes[i] != c {
		return -1
	}
	return i
}

// l1Shard is a fixed, GC-surviving LIFO batch cache per class shard. Unlike a
// sync.Pool-hosted magazine, buffers parked in l1Shard are never dropped by GC
// under tight GOMEMLIMIT (preventing L1-empty -> L2-pop -> GC oscillation),
// are accounted against retainedBytes, are visible in Occupancy, and expire
// after bucketTTL via the background sweeper.
type l1Shard struct {
	mu      sync.Mutex
	n       int
	lastSec int64 // coarse second of last PutBuffer/stash into this shard
	credit  int64 // local byte credit reserved from retainedBytes
	ptrs    [maxMagCap]*byte
	_       cpu.CacheLinePad
}

// l1ShardTokens holds static shard indices [0..numL1Shards-1] whose addresses
// are stored in l1AffinityPool for zero-allocation per-P shard affinity. When
// GC clears l1AffinityPool, only the tiny routing hint is lost (never any
// pooled buffers) and re-acquiring a token allocates zero heap memory.
var (
	l1ShardTokens  [numL1Shards]uint8
	l1AffinityPool sync.Pool
	l1ShardSeq     atomic.Uint64
	activeL1Shards int
)

func acquireL1Token() *uint8 {
	if v := l1AffinityPool.Get(); v != nil {
		return v.(*uint8)
	}
	idx := uint8(l1ShardSeq.Add(1) % uint64(activeL1Shards))
	return &l1ShardTokens[idx]
}

// lockL1Shard acquires the P-preferred L1 shard mutex, probing the next shard
// on contention to spread concurrent Ps without blocking.
func (p *classPool) lockL1Shard() (uint8, *l1Shard) {
	tok := acquireL1Token()
	idx := *tok
	sh := &p.l1[idx]
	if sh.mu.TryLock() {
		l1AffinityPool.Put(tok)
		return idx, sh
	}
	next := uint8((int(idx) + 1) % activeL1Shards)
	sh2 := &p.l1[next]
	if sh2.mu.TryLock() {
		l1AffinityPool.Put(&l1ShardTokens[next])
		return next, sh2
	}
	l1AffinityPool.Put(tok)
	sh.mu.Lock()
	return idx, sh
}

// statShard holds per-class counters padded to a full cache line so concurrent
// Ps updating different shards never false-share.
type statShard struct {
	gets      atomic.Uint64
	puts      atomic.Uint64
	l1Hit     atomic.Uint64
	l2Hit     atomic.Uint64
	poolHit   atomic.Uint64
	alloc     atomic.Uint64
	demoted   atomic.Uint64
	abandoned atomic.Uint64 // 8*8 = 64 bytes (1 cache line)
}

// classPool combines fixed GC-surviving sharded L1 caches in front of a
// bounded, GC-surviving, TTL-aware L2 LIFO ring for one size class.
//
// The L2 ring stores pointers and coarse second timestamps in SoA parallel
// slices (ptrs []*byte and putSecs []int64): putSecs is noscan, halving GC
// pointer scan work and eliminating *time.Location pointers.
//
// Lock discipline: sh.mu and p.mu are NEVER held simultaneously (and
// reclaimIdleCredits uses TryLock exclusively), making deadlocks impossible.
type classPool struct {
	// Immutable class metadata (read-mostly cache line)
	size   int   // exact buffer size for this class, immutable after init
	magCap int   // per-shard L1 capacity, immutable after init
	max    int   // hard L2 ring cap (bucketMax), immutable after init
	shQ    int64 // per-L1-shard byte credit quantum, immutable after init
	l2Q    int64 // per-L2-ring byte credit quantum, immutable after init
	_      cpu.CacheLinePad

	// Fixed GC-surviving L1 shards (P-affine via l1AffinityPool).
	l1 [numL1Shards]l1Shard

	// Sharded cumulative counters surfaced via PoolStats / AllClassStats.
	shards [numStatShards]statShard

	// L2 GC-surviving ring (batch-accessed under mu)
	mu           sync.Mutex
	ptrs         []*byte // GC-scanned ring backing array, len == cap
	putSecs      []int64 // noscan timestamps (seconds since clockEpoch), len == cap
	head         int     // index of the oldest entry
	n            int     // number of live entries
	cap          int     // current ring capacity (power of two, grows toward max)
	mask         int     // cap - 1
	credit       int64   // local byte credit reserved from retainedBytes
	scratch      []*byte // sweeper detach list, reused across sweeps
	shrinkStreak int     // consecutive sweeps at or below cap/4

	// trace records caller stacks of outstanding GetBuffer calls (see
	// EnableTrackingStack). It is inert unless tracking is enabled.
	trace traceTracker
	_     cpu.CacheLinePad
}

var (
	pools      [numClasses]sync.Pool // L3 sync.Pool fallback: overflow/demoted, cleared by GC
	classPools [numClasses]classPool // L1 GC-surviving shards + L2 GC-surviving ring

	// clockEpoch is the monotonic reference point; coarseSec is refreshed once
	// per second by the background sweeper goroutine, avoiding per-PutBuffer
	// time.Now() calls.
	clockEpoch = time.Now()
	coarseSec  atomic.Int64

	// poolBudgetTotal is the total bytes all class pools (L1 + L2) may retain
	// together, derived from the memory the process may use (see computePoolBudget).
	// retainedBytes tracks the exact sum of live L1 + L2 buffer bytes plus
	// cached per-shard/per-ring local credits.
	poolBudgetTotal int64
	retainedBytes   atomic.Int64

	// EnableTrackingStack records the caller stack of every GetBuffer and
	// offsets it on PutBuffer, so PoolStackTrace can report leaked buffers.
	// It is off by default and should only be enabled for leak diagnosis.
	EnableTrackingStack atomic.Bool

	// sweepLockHold, when set, receives the duration of each sweep's critical
	// section. It exists for the lock-contention benchmark; production leaves
	// it nil, which costs one nil check per sweep.
	sweepLockHold func(time.Duration)
)

func timeToCoarseSec(t time.Time) int64 {
	return int64(t.Sub(clockEpoch) / time.Second)
}

func magCapForSize(size int) int {
	switch {
	case size <= 8192:
		return 16
	case size <= 32768:
		return 8
	default:
		return 4
	}
}

// creditQuantumForClass computes scaled local byte credit quanta for a size
// class so small classes do not lock up large unused chunks of a tight budget.
func creditQuantumForClass(size, magCap int) (shQ, l2Q int64) {
	shQ = min(max(int64(size)*4, 2<<10), 64<<10)
	if shQ < int64(size) {
		shQ = int64(size)
	}
	l2Q = min(max(int64(size)*int64(magCap), 4<<10), 128<<10)
	if l2Q < int64(size) {
		l2Q = int64(size)
	}
	return shQ, l2Q
}

func init() {
	for i := range numL1Shards {
		l1ShardTokens[i] = uint8(i)
	}
	activeL1Shards = min(numL1Shards, max(2, runtime.GOMAXPROCS(0)))
	poolBudgetTotal = computePoolBudget()
	for i := range numClasses {
		size := classSizes[i]
		magCap := magCapForSize(size)
		shQ, l2Q := creditQuantumForClass(size, magCap)
		classPools[i].size = size
		classPools[i].magCap = magCap
		classPools[i].shQ = shQ
		classPools[i].l2Q = l2Q
		classPools[i].max = bucketMax(size)
		classPools[i].cap = min(initialRingSize, classPools[i].max)
		classPools[i].mask = classPools[i].cap - 1
	}
	// Background goroutine updates the coarse monotonic second clock at 1 Hz
	// and periodically (every bucketTTL/2 = 90s) demotes expired L2 ring
	// entries into the GC-cleared sync.Pool fallback.
	go func() {
		const sweepTicks = int((bucketTTL / 2) / time.Second)
		t := time.NewTicker(time.Second)
		defer t.Stop()
		ticks := 0
		for range t.C {
			now := time.Now()
			coarseSec.Store(timeToCoarseSec(now))
			ticks++
			if ticks >= sweepTicks {
				ticks = 0
				for i := range classPools {
					classPools[i].sweepExpired(i, now)
				}
			}
		}
	}()
}

// bucketMax returns the max number of buffers a size class may retain: the
// shared byte budget divided by the class size, clamped to maxBucketCount and
// rounded down to a power of two (the ring indexes with a mask).
func bucketMax(size int) int {
	m := max(min(int(poolBudgetTotal/int64(size)), maxBucketCount), 1)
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
	b := min(max(lim/poolBudgetDivisor, minPoolBudget), maxPoolBudget)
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
	for line := range strings.SplitSeq(string(data), "\n") {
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

// GetBuffer gets a buffer from pool, size should in range: [1, 73728],
// otherwise, this function will call make([]byte, size) directly.
func GetBuffer(size int) []byte {
	if size >= 1 && size <= maxsize {
		i := sizeToClass(size)
		p := &classPools[i]
		class := p.size
		if EnableTrackingStack.Load() {
			p.trace.get(captureStack())
		}
		if class <= smallClassSize {
			p.shards[0].gets.Add(1)
			if ptr := pools[i].Get(); ptr != nil {
				p.shards[0].poolHit.Add(1)
				return unsafe.Slice(ptr.(*byte), class)[:size]
			}
			p.shards[0].alloc.Add(1)
			return make([]byte, class)[:size]
		}
		// Fast path: fixed GC-surviving per-P L1 shard.
		idx, sh := p.lockL1Shard()
		stat := &p.shards[idx]
		if sh.n > 0 {
			sh.n--
			ptr := sh.ptrs[sh.n]
			sh.ptrs[sh.n] = nil
			releaseCredit(&sh.credit, int64(class), p.shQ)
			sh.mu.Unlock()
			stat.gets.Add(1)
			stat.l1Hit.Add(1)
			return unsafe.Slice(ptr, class)[:size]
		}
		sh.mu.Unlock()
		stat.gets.Add(1)

		// Slow path 1: batch-refill L1 shard from L2 GC-surviving ring.
		var stash [maxMagCap]*byte
		if ret, nStash := p.getBatch(&stash); ret != nil {
			if nStash > 0 {
				sh.mu.Lock()
				space := p.magCap - sh.n
				push := min(nStash, space)
				if push > 0 {
					copy(sh.ptrs[sh.n:sh.n+push], stash[:push])
					sh.n += push
					sh.lastSec = coarseSec.Load()
				}
				sh.mu.Unlock()
				if push < nStash {
					p.putBatchPaid(i, stash[push:nStash])
				}
			}
			stat.l2Hit.Add(1)
			return unsafe.Slice(ret, class)[:size]
		}

		// Slow path 2: work-steal one buffer from another non-empty L1 shard
		// (reuses buffers stranded by P migration without cold allocation).
		if ptr := p.stealL1(idx); ptr != nil {
			stat.l1Hit.Add(1)
			return unsafe.Slice(ptr, class)[:size]
		}

		// Fallback: L3 GC-cleared overflow sync.Pool.
		if ptr := pools[i].Get(); ptr != nil {
			stat.poolHit.Add(1)
			return unsafe.Slice(ptr.(*byte), class)[:size]
		}
		stat.alloc.Add(1)
		return make([]byte, class)[:size] // class-sized, so PutBuffer pools it back
	}
	return make([]byte, size)
}

// PutBuffer puts a buffer into pool.
func PutBuffer(buf []byte) {
	// Only exact size-class capacities may enter a bucket: GetBuffer re-slices
	// pooled buffers to the requested size, so a buffer with an arbitrary cap
	// (e.g. grown by append or from an external pool like cap=576) must be ignored.
	i := exactClassIndex(cap(buf))
	if i < 0 {
		return
	}
	p := &classPools[i]
	if EnableTrackingStack.Load() {
		p.trace.put(captureStack())
	}
	ptr := unsafe.SliceData(buf)
	if p.size <= smallClassSize {
		p.shards[0].puts.Add(1)
		pools[i].Put(ptr)
		return
	}
	idx, sh := p.lockL1Shard()
	p.shards[idx].puts.Add(1)
	if !acquireCredit(&sh.credit, int64(p.size), p.shQ) {
		sh.mu.Unlock()
		if !p.tryReplaceExpiredHead(i, ptr) {
			pools[i].Put(ptr)
		}
		return
	}
	nowSec := coarseSec.Load()
	if sh.n < p.magCap {
		sh.ptrs[sh.n] = ptr
		sh.n++
		sh.lastSec = nowSec
		sh.mu.Unlock()
		return
	}
	// Shard full: detach oldest half into a stack batch, shift newest half + ptr
	// down, unlock sh.mu BEFORE touching p.mu, then push the already-paid batch
	// into the L2 ring.
	half := max(p.magCap/2, 1)
	var batch [maxMagCap]*byte
	copy(batch[:half], sh.ptrs[:half])
	rem := sh.n - half
	copy(sh.ptrs[:rem], sh.ptrs[half:sh.n])
	sh.ptrs[rem] = ptr
	for j := rem + 1; j < sh.n; j++ {
		sh.ptrs[j] = nil
	}
	sh.n = rem + 1
	sh.lastSec = nowSec
	sh.mu.Unlock()
	p.putBatchPaid(i, batch[:half])
}

// AbandonBuffer settles the accounting for a buffer obtained from GetBuffer
// that will never come back: the caller is deliberately leaving it to the GC
// (for example a Close that cannot wait for an in-flight reader). Nothing is
// recycled; without this call the class's in-use estimate would count the
// buffer as outstanding forever.
func AbandonBuffer(buf []byte) {
	if i := exactClassIndex(cap(buf)); i >= 0 {
		classPools[i].shards[0].abandoned.Add(1)
	}
}

// reclaimIdleCredits scans all class L2 rings and L1 shards using TryLock only
// (never blocking, hence deadlock-free regardless of any lock held by the
// caller) and returns unallocated local byte credits back to retainedBytes.
func reclaimIdleCredits() int64 {
	var reclaimed int64
	for j := range classPools {
		cp := &classPools[j]
		if cp.size <= smallClassSize {
			continue
		}
		if cp.mu.TryLock() {
			if cp.credit > 0 {
				reclaimed += cp.credit
				cp.credit = 0
			}
			cp.mu.Unlock()
		}
		for s := range activeL1Shards {
			sh := &cp.l1[s]
			if sh.mu.TryLock() {
				if sh.credit > 0 {
					reclaimed += sh.credit
					sh.credit = 0
				}
				sh.mu.Unlock()
			}
		}
	}
	if reclaimed > 0 {
		retainedBytes.Add(-reclaimed)
	}
	return reclaimed
}

// acquireCredit reserves need bytes from *credit, refilling from the global
// retainedBytes budget in quantum steps when exhausted. When the global budget
// appears tight, it reclaims idle credits from other classes/shards once before
// reporting exhaustion. Caller holds the lock protecting *credit.
func acquireCredit(credit *int64, need, quantum int64) bool {
	if *credit >= need {
		*credit -= need
		return true
	}
	reclaimed := false
	for {
		short := need - *credit
		cur := retainedBytes.Load()
		avail := poolBudgetTotal - cur
		if avail < short {
			if !reclaimed {
				reclaimed = true
				if reclaimIdleCredits() > 0 {
					continue
				}
			}
			return false
		}
		grant := quantum
		if grant < short {
			grant = short
		}
		if grant > avail {
			grant = avail
		}
		if retainedBytes.CompareAndSwap(cur, cur+grant) {
			*credit += grant - need
			return true
		}
	}
}

// releaseCredit returns bytes to *credit, flushing excess back to retainedBytes
// when *credit reaches 2*quantum. Caller holds the lock protecting *credit.
func releaseCredit(credit *int64, bytes, quantum int64) {
	*credit += bytes
	if *credit >= 2*quantum {
		flush := *credit - quantum
		*credit = quantum
		retainedBytes.Add(-flush)
	}
}

// stealL1 pops one buffer from another non-empty L1 shard using TryLock.
// Called only on the slow path when both the local L1 shard and L2 ring are empty.
func (p *classPool) stealL1(skip uint8) *byte {
	for off := 1; off < activeL1Shards; off++ {
		s := (int(skip) + off) % activeL1Shards
		sh := &p.l1[s]
		if !sh.mu.TryLock() {
			continue
		}
		if sh.n > 0 {
			sh.n--
			ptr := sh.ptrs[sh.n]
			sh.ptrs[sh.n] = nil
			releaseCredit(&sh.credit, int64(p.size), p.shQ)
			sh.mu.Unlock()
			return ptr
		}
		sh.mu.Unlock()
	}
	return nil
}

// tryReplaceExpiredHead checks if the L2 ring is full with an expired head;
// if so, it overwrites the head with ptr (zero net retainedBytes change) and
// demotes the expired buffer to pools[i].
func (p *classPool) tryReplaceExpiredHead(i int, ptr *byte) bool {
	nowSec := coarseSec.Load()
	p.mu.Lock()
	if p.n == p.cap && p.n > 0 && nowSec-p.putSecs[p.head] > bucketTTLSecs {
		evicted := p.ptrs[p.head]
		p.ptrs[p.head] = ptr
		p.putSecs[p.head] = nowSec
		p.head = (p.head + 1) & p.mask
		p.mu.Unlock()
		p.shards[0].demoted.Add(1)
		pools[i].Put(evicted)
		return true
	}
	p.mu.Unlock()
	return false
}

// getBatch pops up to magCap/2 newest buffers from the L2 ring in a single lock
// acquisition. Returns the newest buffer directly (releasing 1 buffer's byte
// credit since it leaves the pool) and places up to take-1 remaining buffers
// (still paid in retainedBytes) into stash in oldest-to-newest order.
func (p *classPool) getBatch(stash *[maxMagCap]*byte) (*byte, int) {
	p.mu.Lock()
	if p.n == 0 {
		p.mu.Unlock()
		return nil, 0
	}
	want := max(p.magCap/2, 1)
	take := min(p.n, want)
	start := p.n - take
	for j := 0; j < take-1; j++ {
		idx := (p.head + start + j) & p.mask
		stash[j] = p.ptrs[idx]
		p.ptrs[idx] = nil
		p.putSecs[idx] = 0
	}
	topIdx := (p.head + p.n - 1) & p.mask
	ret := p.ptrs[topIdx]
	p.ptrs[topIdx] = nil
	p.putSecs[topIdx] = 0
	p.n -= take
	// Only ret leaves the pool; the other take-1 buffers remain accounted as
	// paid while moving into L1.
	releaseCredit(&p.credit, int64(p.size), p.l2Q)
	p.mu.Unlock()
	return ret, take - 1
}

// putBatchPaid inserts a batch of already-budgeted pointers (previously
// accounted in retainedBytes by an L1 shard) into the L2 ring under a single
// lock. Any evicted expired-head or overflow entries leave the pool, so their
// credit is released back to p.credit and the buffers are handed to pools[i]
// after unlocking p.mu.
func (p *classPool) putBatchPaid(i int, batch []*byte) {
	nowSec := coarseSec.Load()
	size := int64(classSizes[i])
	var overflow [maxMagCap]*byte
	nOverflow := 0
	var demoted uint64
	var released int64

	p.mu.Lock()
	if p.ptrs == nil {
		p.ptrs = make([]*byte, p.cap)
		p.putSecs = make([]int64, p.cap)
	}
	for _, ptr := range batch {
		if p.n == p.cap {
			if nowSec-p.putSecs[p.head] > bucketTTLSecs {
				overflow[nOverflow] = p.ptrs[p.head]
				nOverflow++
				demoted++
				released += size
				p.ptrs[p.head] = ptr
				p.putSecs[p.head] = nowSec
				p.head = (p.head + 1) & p.mask
				continue
			}
			if p.cap >= p.max {
				overflow[nOverflow] = ptr
				nOverflow++
				released += size
				continue
			}
			p.grow()
			idx := (p.head + p.n) & p.mask
			p.ptrs[idx] = ptr
			p.putSecs[idx] = nowSec
			p.n++
			continue
		}
		idx := (p.head + p.n) & p.mask
		p.ptrs[idx] = ptr
		p.putSecs[idx] = nowSec
		p.n++
	}
	if released > 0 {
		releaseCredit(&p.credit, released, p.l2Q)
	}
	p.mu.Unlock()

	if demoted > 0 {
		p.shards[0].demoted.Add(demoted)
	}
	for j := 0; j < nOverflow; j++ {
		pools[i].Put(overflow[j])
	}
}

// sweepExpired demotes ring entries idle past bucketTTL to the GC-cleared
// sync.Pool fallback and, when the ring has stayed at or below a quarter of
// its capacity for shrinkAfterSweeps sweeps, halves it.
func (p *classPool) sweepExpired(i int, now time.Time) {
	size := int64(classSizes[i])
	nowSec := timeToCoarseSec(now)

	var holdStart time.Time
	if sweepLockHold != nil {
		holdStart = time.Now()
	}
	p.mu.Lock()
	warmCount := p.cap >> warmCapShift
	k := p.expiredPrefix(nowSec, warmCount)
	live := int64(p.n - k)
	var gets, puts, abandoned uint64
	for s := range p.shards {
		gets += p.shards[s].gets.Load()
		puts += p.shards[s].puts.Load()
		abandoned += p.shards[s].abandoned.Load()
	}
	if outs := int64(gets) - int64(puts) - int64(abandoned); outs > 0 {
		live += outs
	}
	shrink := p.cap > initialRingSize && live <= int64(p.cap>>2)
	if shrink {
		p.shrinkStreak++
		if p.shrinkStreak < shrinkAfterSweeps {
			shrink = false
		}
	} else {
		p.shrinkStreak = 0
	}
	keep := p.n - k
	if shrink {
		keep /= 2
	}
	detach := p.n - keep

	var scratch []*byte
	if detach > 0 {
		if cap(p.scratch) < detach {
			p.scratch = make([]*byte, detach)
		}
		scratch = p.scratch[:detach]
		head, n := p.head, p.n
		for j := 0; j < detach; j++ {
			idx := (head + j) & p.mask
			scratch[j] = p.ptrs[idx]
			p.ptrs[idx] = nil
			p.putSecs[idx] = 0
		}
		p.head = (head + detach) & p.mask
		p.n = n - detach
		p.credit += size * int64(detach)
		p.shards[0].demoted.Add(uint64(detach))
	}
	// Flush local byte credit on sweep so idle classes return budget to the global pool.
	if (detach > 0 || p.n == 0) && p.credit > 0 {
		retainedBytes.Add(-p.credit)
		p.credit = 0
	}
	if shrink {
		newCap := max(initialRingSize, p.cap/2)
		if keep > 0 {
			ptrs := make([]*byte, newCap)
			putSecs := make([]int64, newCap)
			for j := 0; j < keep; j++ {
				src := (p.head + j) & p.mask
				ptrs[j] = p.ptrs[src]
				putSecs[j] = p.putSecs[src]
			}
			p.ptrs = ptrs
			p.putSecs = putSecs
		} else {
			p.ptrs = nil
			p.putSecs = nil
		}
		p.head, p.n = 0, keep
		p.cap, p.mask = newCap, newCap-1
		p.shrinkStreak = 0
		if cap(p.scratch) > newCap {
			p.scratch = nil
		}
	}
	p.mu.Unlock()
	if sweepLockHold != nil {
		sweepLockHold(time.Since(holdStart))
	}

	for _, ptr := range scratch {
		pools[i].Put(ptr)
	}

	// Sweep idle L1 shards independently (never nested with p.mu): demote
	// buffers idle past bucketTTL to L3 and flush idle shard byte credits.
	if p.size > smallClassSize {
		var l1Detach [maxMagCap]*byte
		for s := range activeL1Shards {
			sh := &p.l1[s]
			sh.mu.Lock()
			if sh.n > 0 && nowSec-sh.lastSec > bucketTTLSecs {
				nDet := sh.n
				copy(l1Detach[:nDet], sh.ptrs[:nDet])
				for j := 0; j < nDet; j++ {
					sh.ptrs[j] = nil
				}
				sh.n = 0
				flush := sh.credit + int64(nDet)*size
				sh.credit = 0
				sh.mu.Unlock()
				if flush > 0 {
					retainedBytes.Add(-flush)
				}
				p.shards[s].demoted.Add(uint64(nDet))
				for j := 0; j < nDet; j++ {
					pools[i].Put(l1Detach[j])
				}
				continue
			}
			if sh.n == 0 && sh.credit > 0 {
				flush := sh.credit
				sh.credit = 0
				sh.mu.Unlock()
				retainedBytes.Add(-flush)
				continue
			}
			sh.mu.Unlock()
		}
	}
}

// expiredPrefix returns how many of the ring's oldest entries are expired.
func (p *classPool) expiredPrefix(nowSec int64, warmCount int) int {
	aboveWarm := max(p.n-warmCount, 0)
	cutoff := nowSec - bucketTTLSecs
	lo, hi := 0, aboveWarm
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if p.putSecs[(p.head+mid)&p.mask] < cutoff {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo
}

// get pops one newest buffer (LIFO) directly from the L2 ring, or nil if empty.
func (p *classPool) get(class, req int) []byte {
	p.mu.Lock()
	if p.n == 0 {
		p.mu.Unlock()
		return nil
	}
	idx := (p.head + p.n - 1) & p.mask
	ptr := p.ptrs[idx]
	p.ptrs[idx] = nil
	p.putSecs[idx] = 0
	p.n--
	releaseCredit(&p.credit, int64(class), p.l2Q)
	p.mu.Unlock()
	return unsafe.Slice(ptr, class)[:req]
}

// put appends a single ptr directly to the L2 ring.
func (p *classPool) put(i int, ptr *byte) bool {
	nowSec := coarseSec.Load()
	size := int64(classSizes[i])
	var evicted *byte

	p.mu.Lock()
	if p.ptrs == nil {
		p.ptrs = make([]*byte, p.cap)
		p.putSecs = make([]int64, p.cap)
	}
	if p.n == p.cap {
		if nowSec-p.putSecs[p.head] > bucketTTLSecs {
			evicted = p.ptrs[p.head]
			p.ptrs[p.head] = ptr
			p.putSecs[p.head] = nowSec
			p.head = (p.head + 1) & p.mask
			p.mu.Unlock()
			p.shards[0].demoted.Add(1)
			pools[i].Put(evicted)
			return true
		}
		if p.cap >= p.max || !acquireCredit(&p.credit, size, p.l2Q) {
			p.mu.Unlock()
			return false
		}
		p.grow()
		idx := (p.head + p.n) & p.mask
		p.ptrs[idx] = ptr
		p.putSecs[idx] = nowSec
		p.n++
		p.mu.Unlock()
		return true
	}
	if !acquireCredit(&p.credit, size, p.l2Q) {
		p.mu.Unlock()
		return false
	}
	idx := (p.head + p.n) & p.mask
	p.ptrs[idx] = ptr
	p.putSecs[idx] = nowSec
	p.n++
	p.mu.Unlock()
	return true
}

// grow doubles the ring capacity (up to max), re-lining the live entries so
// head becomes 0. Callers hold p.mu.
func (p *classPool) grow() {
	newCap := min(p.cap*2, p.max)
	ptrs := make([]*byte, newCap)
	putSecs := make([]int64, newCap)
	for i := 0; i < p.n; i++ {
		src := (p.head + i) & p.mask
		ptrs[i] = p.ptrs[src]
		putSecs[i] = p.putSecs[src]
	}
	p.ptrs = ptrs
	p.putSecs = putSecs
	p.head = 0
	p.mask = newCap - 1
	p.cap = newCap
}

// Stats is a per-class snapshot filled by PoolStats into a StatsSnapshot. The
// counters are cumulative since process start; Occupancy and Max describe the
// pool's current fill. Reuse efficiency is a rate, so it is derived from the
// counters (see HitRate and RingHitRate) rather than stored.
type Stats struct {
	Gets      uint64 // GetBuffer calls for this class (poolable sizes)
	Puts      uint64 // PutBuffer calls that pooled a buffer in this class
	RingHit   uint64 // served by L1 shard or L2 ring
	PoolHit   uint64 // served by the sync.Pool fallback
	Alloc     uint64 // all tiers missed: served by a fresh make
	Demoted   uint64 // entries demoted to sync.Pool (sweep, shrink or expired-head reuse)
	Abandoned uint64 // buffers the caller left to the GC instead of returning them
	Occupancy int    // live buffers currently held by L1 shards + L2 ring
	Max       int    // current L2 ring capacity (grows from initialRingSize)
}

// ClassStats is a per-exact-class snapshot returned by AllClassStats. Unlike
// StatsSnapshot (which aggregates half-step classes into power-of-2 slots for
// backward compatibility), ClassStats reports every internal size class
// verbatim along with separate L1 and L2 occupancy counts.
type ClassStats struct {
	Size        int    // exact buffer capacity in bytes (e.g. 2048, 6144, 73728)
	Gets        uint64 // GetBuffer calls for this class
	Puts        uint64 // PutBuffer calls that pooled a buffer in this class
	L1Hit       uint64 // served by an L1 shard (local hit or cross-shard steal)
	L2Hit       uint64 // served by batch-refilling from the L2 ring
	RingHit     uint64 // L1Hit + L2Hit (kept for backward compatibility)
	PoolHit     uint64 // served by the sync.Pool fallback
	Alloc       uint64 // all tiers missed: served by a fresh make
	Demoted     uint64 // entries demoted to sync.Pool (sweep, shrink or expired-head reuse)
	Abandoned   uint64 // buffers the caller left to the GC instead of returning them
	L1Occupancy int    // live buffers currently held across L1 shards
	L2Occupancy int    // live buffers currently held by the L2 ring
	Occupancy   int    // total live buffers (L1Occupancy + L2Occupancy)
	Max         int    // current L2 ring capacity (grows from initialRingSize)
	L1Cap       int    // total L1 capacity across active shards (activeL1Shards * magCap)
	CreditBytes int64  // unallocated byte credits currently cached in this class
}

// BudgetStats summarizes the global byte budget shared by all size classes.
type BudgetStats struct {
	TotalBytes    int64 // global byte budget (poolBudgetTotal)
	ReservedBytes int64 // bytes currently reserved from budget (ActualBytes + cached credits)
	ActualBytes   int64 // exact bytes held in live L1 + L2 buffers across all classes
}

// HitRate is the overall reuse efficiency: the fraction of GetBuffer calls
// served by a pooled buffer instead of a fresh allocation.
func (s Stats) HitRate() float64 {
	if s.Gets == 0 {
		return 0
	}
	return float64(s.Gets-s.Alloc) / float64(s.Gets)
}

// RingHitRate is the fraction of GetBuffer calls served by the primary pool
// (L1 shards + GC-surviving L2 ring).
func (s Stats) RingHitRate() float64 {
	if s.Gets == 0 {
		return 0
	}
	return float64(s.RingHit) / float64(s.Gets)
}

// StatsSnapshot is a fixed-size array of per-class Stats, indexed by power-of-2
// class index (1 << i). Half-step classes above 4 KiB are aggregated into their
// enclosing power-of-2 slot. PoolStats fills it in place so callers can reuse a
// single snapshot across samples without reallocating.
type StatsSnapshot [num]Stats

// AllClassStats returns a per-exact-class snapshot for all internal size
// classes together with the global byte budget summary.
func AllClassStats() ([]ClassStats, BudgetStats) {
	out := make([]ClassStats, numClasses)
	var actual int64
	for i := range classPools {
		cs := classPools[i].classStats()
		out[i] = cs
		actual += int64(cs.Occupancy) * int64(cs.Size)
	}
	budget := BudgetStats{
		TotalBytes:    poolBudgetTotal,
		ReservedBytes: retainedBytes.Load(),
		ActualBytes:   actual,
	}
	return out, budget
}

// PoolStats fills dst with a snapshot of every class pool's counters and
// occupancy. The caller owns dst and may reuse it across samples to avoid
// allocating on every read.
func PoolStats(dst *StatsSnapshot) {
	*dst = StatsSnapshot{}
	for i := range classPools {
		st := classPools[i].stats()
		slot := statsSlot[i]
		d := &dst[slot]
		d.Gets += st.Gets
		d.Puts += st.Puts
		d.RingHit += st.RingHit
		d.PoolHit += st.PoolHit
		d.Alloc += st.Alloc
		d.Demoted += st.Demoted
		d.Abandoned += st.Abandoned
		d.Occupancy += st.Occupancy
		if isPrimarySlot[i] || st.Gets > 0 || st.Occupancy > 0 {
			d.Max += st.Max
		}
	}
}

// classStats snapshots one class pool's exact L1/L2 occupancy, cached credits,
// and sharded cumulative counters.
func (p *classPool) classStats() ClassStats {
	p.mu.Lock()
	l2n := p.n
	c := p.cap
	credits := p.credit
	p.mu.Unlock()

	var l1n int
	var l1Cap int
	if p.size > smallClassSize {
		l1Cap = activeL1Shards * p.magCap
		for s := range activeL1Shards {
			sh := &p.l1[s]
			sh.mu.Lock()
			l1n += sh.n
			credits += sh.credit
			sh.mu.Unlock()
		}
	}

	cs := ClassStats{
		Size:        p.size,
		L1Occupancy: l1n,
		L2Occupancy: l2n,
		Occupancy:   l1n + l2n,
		Max:         c,
		L1Cap:       l1Cap,
		CreditBytes: credits,
	}
	for s := range p.shards {
		cs.Gets += p.shards[s].gets.Load()
		cs.Puts += p.shards[s].puts.Load()
		cs.L1Hit += p.shards[s].l1Hit.Load()
		cs.L2Hit += p.shards[s].l2Hit.Load()
		cs.PoolHit += p.shards[s].poolHit.Load()
		cs.Alloc += p.shards[s].alloc.Load()
		cs.Demoted += p.shards[s].demoted.Load()
		cs.Abandoned += p.shards[s].abandoned.Load()
	}
	cs.RingHit = cs.L1Hit + cs.L2Hit
	return cs
}

// stats snapshots one class pool into the legacy Stats struct.
func (p *classPool) stats() Stats {
	cs := p.classStats()
	return Stats{
		Gets:      cs.Gets,
		Puts:      cs.Puts,
		RingHit:   cs.RingHit,
		PoolHit:   cs.PoolHit,
		Alloc:     cs.Alloc,
		Demoted:   cs.Demoted,
		Abandoned: cs.Abandoned,
		Occupancy: cs.Occupancy,
		Max:       cs.Max,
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
// size (e.g. 1024 for the 1K bucket, 6144 for 6K, ... up to 73728). Both are
// empty unless EnableTrackingStack was set while the buffers were acquired.
func PoolStackTrace(class int) (gets, puts []StackTraceEntry) {
	if class < 1 || class > maxsize {
		return nil, nil
	}
	i := sizeToClass(class)
	return classPools[i].trace.snapshot()
}
