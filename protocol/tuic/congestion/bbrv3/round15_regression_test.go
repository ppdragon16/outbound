package bbrv3

import (
	"math"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/congestion"
)

func TestBytesFromBandwidthAndTimeDeltaNoOverflow(t *testing.T) {
	// 1 Gbps * 15s overflows signed int64 if multiplied directly in bit*ns.
	bw := Bandwidth(1_000_000_000) // 1 Gbps
	got := bytesFromBandwidthAndTimeDelta(bw, 15*time.Second)
	want := congestion.ByteCount(1_875_000_000)
	if got != want {
		t.Fatalf("bytesFromBandwidthAndTimeDelta(1Gbps, 15s) = %d, want %d", got, want)
	}
	if bytesFromBandwidthAndTimeDelta(bw, -time.Second) != 0 {
		t.Fatal("negative delta must return 0")
	}
	if bytesFromBandwidthAndTimeDelta(math.MaxInt64, math.MaxInt64) != math.MaxInt64 {
		t.Fatal("extreme product must saturate at math.MaxInt64")
	}
	if td := timeDeltaFromBytesAndBandwidth(math.MaxInt64, math.MaxInt64); td != 8*time.Second {
		t.Fatalf("timeDeltaFromBytesAndBandwidth(MaxInt64, MaxInt64) = %v, want %v", td, 8*time.Second)
	}
}

func TestEmptyCongestionEventPreservesInFlightSamplerState(t *testing.T) {
	now := time.Now()
	s := NewBbr3Sender(DefaultClock{}, 1200)
	s.OnPacketSent(now, 0, 1, 1200, true)
	s.OnCongestionEventEx(1200, now.Add(10*time.Millisecond), nil, nil)
	s.OnCongestionEventEx(
		1200,
		now.Add(20*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1200}},
		nil,
	)
	if got := s.sampler.TotalBytesAcked(); got != 1200 {
		t.Fatalf("empty OnCongestionEventEx evicted in-flight packet: TotalBytesAcked = %d, want 1200", got)
	}
}

func TestMaybeAppLimitedNilRTTStatsNoPanic(t *testing.T) {
	s := NewBbr3Sender(DefaultClock{}, 1200)
	s.rttStats = nil
	s.minRtt = 0
	s.maybeAppLimited(0) // must not panic
}

func TestOnCongestionEventAckOnlyPlusLossLeavesRateSampleInvalid(t *testing.T) {
	now := time.Now()
	s := NewBbr3Sender(DefaultClock{}, 1200)
	// Send one tracked packet (PN 1) and lose it, alongside an untracked ACK-only PN 2.
	s.OnPacketSent(now, 0, 1, 1200, true)
	roundBefore := s.roundCount
	s.OnCongestionEventEx(
		1200,
		now.Add(20*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 2, BytesAcked: 0}},
		[]congestion.LostPacketInfo{{PacketNumber: 1, BytesLost: 1200}},
	)
	if s.roundCount != roundBefore {
		t.Fatalf("ACK-only+loss event must not advance roundCount: before=%d after=%d", roundBefore, s.roundCount)
	}
}
