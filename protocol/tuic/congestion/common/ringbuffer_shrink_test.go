package common

import (
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/congestion"
)

func TestRingBufferShrinkIfEmpty(t *testing.T) {
	var r RingBuffer[int]
	r.Init(4)

	// Grow to 16 via a burst, exercising the wrap-around path.
	for i := 0; i < 15; i++ {
		r.PushBack(i)
	}
	if got := len(r.ring); got != 16 {
		t.Fatalf("expected ring capacity 16 after burst, got %d", got)
	}

	// Non-empty rings never shrink, even when well below capacity. This guards
	// against grow/shrink allocation thrash during active congestion control.
	if r.ShrinkIfEmpty() {
		t.Fatal("expected no shrink while elements are still present")
	}
	if got := len(r.ring); got != 16 {
		t.Fatalf("expected capacity 16, got %d", got)
	}

	// Drain fully, then shrink back to minSize.
	for !r.Empty() {
		r.PopFront()
	}
	if !r.ShrinkIfEmpty() {
		t.Fatal("expected shrink when empty")
	}
	if got := len(r.ring); got != 4 {
		t.Fatalf("expected capacity 4 after shrink, got %d", got)
	}
	if !r.Empty() {
		t.Fatal("ring should be empty after shrink")
	}

	// Idempotent: already at minSize, no further shrink.
	if r.ShrinkIfEmpty() {
		t.Fatal("expected no shrink at minSize")
	}
}

func TestRingBufferShrinkThenRegrow(t *testing.T) {
	var r RingBuffer[int]
	r.Init(4)
	for i := 0; i < 20; i++ {
		r.PushBack(i)
	}
	for !r.Empty() {
		r.PopFront()
	}
	if !r.ShrinkIfEmpty() {
		t.Fatal("expected shrink when empty")
	}
	// After shrinking, the ring must be fully functional again.
	for i := 100; i < 110; i++ {
		r.PushBack(i)
	}
	for i := 100; i < 110; i++ {
		if got := r.PopFront(); got != i {
			t.Fatalf("PopFront = %d, want %d", got, i)
		}
	}
}

func TestRingBufferShrinkIfUnderutilized(t *testing.T) {
	t.Run("non-wrapped and minOps threshold", func(t *testing.T) {
		var r RingBuffer[int]
		r.Init(4)
		for i := range 30 {
			r.PushBack(i)
		}
		if got := len(r.ring); got != 32 {
			t.Fatalf("cap = %d, want 32", got)
		}
		// Leave 4 elements (4/32 == 1/8, underutilized boundary).
		for range 26 {
			r.PopFront()
		}
		const minOps = 4
		for i := range minOps - 1 {
			if r.ShrinkIfUnderutilized(minOps) {
				t.Fatalf("shrank prematurely at op %d", i+1)
			}
		}
		if !r.ShrinkIfUnderutilized(minOps) {
			t.Fatal("expected shrink on minOps-th call")
		}
		if got := len(r.ring); got != 16 {
			t.Fatalf("cap = %d, want 16 after halving", got)
		}
		for want := 26; want < 30; want++ {
			if got := r.PopFront(); got != want {
				t.Fatalf("PopFront = %d, want %d", got, want)
			}
		}
	})

	t.Run("wrapped-around and high-util reset", func(t *testing.T) {
		var r RingBuffer[int]
		r.Init(4)
		for i := range 32 {
			r.PushBack(i)
		}
		// Drain 28 leaving [28,29,30,31], then push 2 more to wrap tailPos < headPos (actually head=28, tail=2).
		for range 28 {
			r.PopFront()
		}
		r.PushBack(32)
		r.PushBack(33)
		// 6/32 > 1/8 -> must reset counter and not shrink.
		if r.ShrinkIfUnderutilized(2) {
			t.Fatal("shrank above 1/8 utilization")
		}
		// Pop 2 so 4 remain spanning the wrap boundary: [30,31,32,33] (headPos=30, tailPos=2).
		if got := r.PopFront(); got != 28 {
			t.Fatalf("PopFront = %d, want 28", got)
		}
		if got := r.PopFront(); got != 29 {
			t.Fatalf("PopFront = %d, want 29", got)
		}
		if r.headPos <= r.tailPos {
			t.Fatalf("expected wrapped state headPos > tailPos, got head=%d tail=%d", r.headPos, r.tailPos)
		}
		if r.ShrinkIfUnderutilized(2) {
			t.Fatal("shrank prematurely after high-util reset")
		}
		if !r.ShrinkIfUnderutilized(2) {
			t.Fatal("expected shrink on wrapped ring")
		}
		if got := len(r.ring); got != 16 {
			t.Fatalf("cap = %d, want 16", got)
		}
		for want := 30; want < 34; want++ {
			if got := r.PopFront(); got != want {
				t.Fatalf("PopFront = %d, want %d", got, want)
			}
		}
	})

	t.Run("floor at minSize and empty delegates", func(t *testing.T) {
		var r RingBuffer[int]
		r.Init(8)
		for i := range 32 {
			r.PushBack(i)
		}
		for range 31 {
			r.PopFront()
		}
		if !r.ShrinkIfUnderutilized(1) || len(r.ring) != 16 {
			t.Fatalf("first shrink failed, cap=%d", len(r.ring))
		}
		if !r.ShrinkIfUnderutilized(1) || len(r.ring) != 8 {
			t.Fatalf("second shrink failed, cap=%d", len(r.ring))
		}
		if r.ShrinkIfUnderutilized(1) || len(r.ring) != 8 {
			t.Fatalf("shrank below minSize, cap=%d", len(r.ring))
		}
		// Empty ring with grown capacity shrinks directly to minSize.
		for i := range 32 {
			r.PushBack(i)
		}
		for !r.Empty() {
			r.PopFront()
		}
		if !r.ShrinkIfUnderutilized(100) || len(r.ring) != 8 {
			t.Fatalf("empty shrink failed, cap=%d", len(r.ring))
		}
	})
}

func TestBandwidthSamplerShrinkOnIdleAndLowUtil(t *testing.T) {
	now := time.Now()
	bs := NewBandwidthSampler(10)
	const burst = 1024
	for i := range burst {
		bs.OnPacketSent(now.Add(time.Duration(i)*time.Microsecond), congestion.PacketNumber(i), 1200, congestion.ByteCount(i*1200), true)
	}
	present, peakCap := bs.ConnectionStateMapStats()
	if present != burst || peakCap < burst {
		t.Fatalf("after burst: present=%d cap=%d, want present=%d cap>=%d", present, peakCap, burst, burst)
	}

	// Draining within the idle cooldown empties the queue without shrinking,
	// preventing grow/shrink thrash between bursts.
	bs.RemoveAllObsoletePackets(now.Add(20 * time.Millisecond))
	present, cooldownCap := bs.ConnectionStateMapStats()
	if present != 0 || cooldownCap != peakCap {
		t.Fatalf("within cooldown: present=%d cap=%d, want 0, %d", present, cooldownCap, peakCap)
	}

	// A second burst within cooldown must reuse the existing ring without reallocating.
	const base2 = congestion.PacketNumber(burst + 10)
	for i := range burst {
		bs.OnPacketSent(now.Add(50*time.Millisecond+time.Duration(i)*time.Microsecond), base2+congestion.PacketNumber(i), 1200, congestion.ByteCount((i+1)*1200), true)
	}
	present, burst2Cap := bs.ConnectionStateMapStats()
	if present != burst || burst2Cap != peakCap {
		t.Fatalf("after second burst: present=%d cap=%d, want %d, %d", present, burst2Cap, burst, peakCap)
	}

	// Draining past the idle cooldown shrinks back to the initial capacity.
	bs.RemoveAllObsoletePackets(now.Add(6 * time.Second))
	present, shrunkCap := bs.ConnectionStateMapStats()
	if present != 0 || shrunkCap != defaultConnectionStateMapQueueSize {
		t.Fatalf("after cooldown: present=%d cap=%d, want 0, %d", present, shrunkCap, defaultConnectionStateMapQueueSize)
	}

	// Zero-time RemoveAllObsoletePackets shrinks unconditionally.
	const base3 = congestion.PacketNumber(base2 + burst + 10)
	for i := range burst {
		bs.OnPacketSent(now.Add(7*time.Second+time.Duration(i)*time.Microsecond), base3+congestion.PacketNumber(i), 1200, congestion.ByteCount((i+1)*1200), true)
	}
	bs.RemoveAllObsoletePackets(time.Time{})
	present, zeroTimeCap := bs.ConnectionStateMapStats()
	if present != 0 || zeroTimeCap != defaultConnectionStateMapQueueSize {
		t.Fatalf("after zero-time drain: present=%d cap=%d, want 0, %d", present, zeroTimeCap, defaultConnectionStateMapQueueSize)
	}

	// Grow again, then keep 2 packets pinned and exercise the underutilized
	// shrink cooldown (no thrash during brief troughs between bursts).
	const base = congestion.PacketNumber(base3 + burst + 10)
	for i := range burst {
		bs.OnPacketSent(now.Add(8*time.Second+time.Duration(i)*time.Millisecond), base+congestion.PacketNumber(i), 1200, congestion.ByteCount((i+1)*1200), true)
	}
	bs.RemoveObsoletePackets(now.Add(9*time.Second), base+burst-2)
	_, afterDrainCap := bs.ConnectionStateMapStats()
	for range 500 {
		bs.RemoveObsoletePackets(now.Add(10*time.Second), base+burst-2)
	}
	if _, capDuringCooldown := bs.ConnectionStateMapStats(); capDuringCooldown != afterDrainCap {
		t.Fatalf("underutilized ring shrank within cooldown: before=%d during=%d", afterDrainCap, capDuringCooldown)
	}

	// Past the 5s cooldown since last high util (~9.023s), the ring halves once and
	// resets the cooldown so an immediate follow-up does not shrink again.
	bs.RemoveObsoletePackets(now.Add(14*time.Second+100*time.Millisecond), base+burst-2)
	present, afterLowUtilCap := bs.ConnectionStateMapStats()
	if present != 2 {
		t.Fatalf("expected 2 remaining packets, got %d", present)
	}
	if afterLowUtilCap >= afterDrainCap {
		t.Fatalf("expected underutilized ring to shrink after cooldown: before=%d after=%d", afterDrainCap, afterLowUtilCap)
	}
	bs.RemoveObsoletePackets(now.Add(15*time.Second+100*time.Millisecond), base+burst-2)
	if _, afterImmediateFollowUp := bs.ConnectionStateMapStats(); afterImmediateFollowUp != afterLowUtilCap {
		t.Fatalf("ring shrank again within reset cooldown: prev=%d after=%d", afterLowUtilCap, afterImmediateFollowUp)
	}
	if bs.connectionStateMap.GetEntry(base+burst-2) == nil || bs.connectionStateMap.GetEntry(base+burst-1) == nil {
		t.Fatal("remaining tracked packets lost after underutilized shrink")
	}

	// Zero-time RemoveObsoletePackets shrinks after underutilizedShrinkOps calls.
	beforeZeroCap := afterLowUtilCap
	for range underutilizedShrinkOps {
		bs.RemoveObsoletePackets(time.Time{}, base+burst-2)
	}
	if _, afterZeroCap := bs.ConnectionStateMapStats(); afterZeroCap >= beforeZeroCap {
		t.Fatalf("expected zero-time RemoveObsoletePackets to shrink: before=%d after=%d", beforeZeroCap, afterZeroCap)
	}
	if bs.connectionStateMap.GetEntry(base+burst-2) == nil || bs.connectionStateMap.GetEntry(base+burst-1) == nil {
		t.Fatal("remaining tracked packets lost after zero-time underutilized shrink")
	}

	// Steady low-utilization traffic (256 < len <= cap/8) on a large ring must
	// not refresh lastHighUtilNs forever and block shrinking.
	bs2 := NewBandwidthSampler(10)
	const largeBurst = 4096
	for i := range largeBurst {
		bs2.OnPacketSent(now.Add(time.Duration(i)*time.Microsecond), congestion.PacketNumber(i), 1200, congestion.ByteCount((i+1)*1200), true)
	}
	_, largeCap := bs2.ConnectionStateMapStats()
	if largeCap < 4096 {
		t.Fatalf("expected largeCap >= 4096, got %d", largeCap)
	}
	// Leave 300 packets (300 > 256, but 300*8 <= 4096) and send/ack at low rate past cooldown.
	nextPN := congestion.PacketNumber(largeBurst)
	bs2.RemoveObsoletePackets(now.Add(100*time.Millisecond), nextPN-300)
	for i := range 6 {
		tSend := now.Add(time.Duration(i+1) * time.Second)
		bs2.OnPacketSent(tSend, nextPN+congestion.PacketNumber(i), 1200, 300*1200, true)
		bs2.RemoveObsoletePackets(tSend, nextPN+congestion.PacketNumber(i)-299)
	}
	if _, shrunkLargeCap := bs2.ConnectionStateMapStats(); shrunkLargeCap >= largeCap {
		t.Fatalf("large ring stayed pinned under steady low-util traffic: before=%d after=%d", largeCap, shrunkLargeCap)
	}
}
