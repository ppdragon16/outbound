package bbrv3

import (
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/congestion"
)

func TestOnPacketSentPriorInFlightAndCwndLimited(t *testing.T) {
	now := time.Unix(1000, 0)
	clk := &fakeClock{now: now}
	s := NewBbr3Sender(clk, 1200)
	s.SetRTTStatsProvider(&fakeRTTStats{srtt: 20 * time.Millisecond})

	// Send first packet: quic-go adds packet size before calling OnPacketSent.
	s.OnPacketSent(now, 1200, 1, 1200, true)
	entry := s.sampler.connectionStateMap.GetEntry(1)
	if entry == nil {
		t.Fatal("packet 1 missing from sampler")
	}
	if entry.sendTimeState.bytesInFlight != 1200 {
		t.Fatalf("txInFlight = %d, want 1200 (must not double-count packet bytes)", entry.sendTimeState.bytesInFlight)
	}
	// First packet from quiescent state must have initialized A_0 timestamp.
	if s.sampler.lastAckedPacketAckTimeNs != 0 {
		t.Fatalf("lastAckedPacketAckTimeNs = %d, want 0 (A_0 initialized)", s.sampler.lastAckedPacketAckTimeNs)
	}

	// Exact bytesInFlight == cwnd must mark sentCwndLimited.
	s.sentCwndLimited = false
	s.OnPacketSent(now.Add(time.Millisecond), s.cwnd, 2, 1200, true)
	if !s.sentCwndLimited {
		t.Fatal("bytesInFlight == cwnd must set sentCwndLimited")
	}

	// OnCongestionEventEx must consume sentCwndLimited before resetting it.
	s.fullBwReached = true
	s.state = stateProbeBWUp
	s.inflightLongterm = s.cwnd
	s.probeUpAckedPerInc = 1200
	s.bwProbeUpAcked = 0
	s.OnCongestionEventEx(
		s.cwnd,
		now.Add(20*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 2, BytesAcked: 1200, ReceivedTime: now.Add(20 * time.Millisecond)}},
		nil,
	)
	if s.sentCwndLimited {
		t.Fatal("sentCwndLimited must be cleared at end of OnCongestionEventEx")
	}
	// probeInflightLongtermUpward ran (was skipped when sentCwndLimited was wiped early).
	if s.inflightLongterm <= s.cwnd {
		t.Fatalf("inflightLongterm = %d, expected upward probing above %d", s.inflightLongterm, s.cwnd)
	}
}

func TestMaxAckHeightTrackerRecordsExtraBytes(t *testing.T) {
	tr := newMaxAckHeightTracker(10)
	t0 := time.Unix(2000, 0)
	// First update initializes epoch.
	tr.Update(Bandwidth(1_000_000)*BytesPerSecond, false, 1, 1, 1, t0, 2000)
	// 1ms elapsed => expected = 1000 bytes; 5000 more bytes acked => epochBytes = 7000, extra = 6000.
	extra := tr.Update(Bandwidth(1_000_000)*BytesPerSecond, false, 2, 2, 2, t0.Add(time.Millisecond), 5000)
	if extra != 6000 {
		t.Fatalf("extra = %d, want 6000", extra)
	}
	if got := tr.Get(); got != 6000 {
		t.Fatalf("MaxAckHeightTracker.Get() = %d, want 6000 (not expectedBytesAcked)", got)
	}
}

func TestBbr3OnPacketSentAckOnlyDoesNotRestartFromIdleAndMaxAckHeightNilSafe(t *testing.T) {
	now := time.Unix(3000, 0)
	clk := &fakeClock{now: now}
	s := NewBbr3Sender(clk, 1200)
	s.SetRTTStatsProvider(&fakeRTTStats{srtt: 20 * time.Millisecond})

	// Sampler in BBRv3 disables its redundant maxAckHeightTracker; max_ack_height() must not panic.
	if got := s.sampler.max_ack_height(); got != 0 {
		t.Fatalf("max_ack_height() on disabled tracker = %d, want 0", got)
	}

	s.sampler.OnAppLimited()
	s.idleRestart = false
	// Non-retransmittable ACK-only packet when bytesInFlight==0 must NOT trigger handleRestartFromIdle.
	s.OnPacketSent(now, 0, 1, 40, false)
	if s.idleRestart {
		t.Fatal("ACK-only packet spuriously triggered handleRestartFromIdle")
	}

	// Retransmittable packet from idle with appLimited MUST trigger handleRestartFromIdle.
	s.OnPacketSent(now.Add(time.Millisecond), 1200, 2, 1200, true)
	if !s.idleRestart {
		t.Fatal("retransmittable packet from idle did not trigger handleRestartFromIdle")
	}
}
