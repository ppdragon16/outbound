package bbr

import (
	"math"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/congestion"
)

type round15FakeRTTStats struct{ srtt time.Duration }

func (f *round15FakeRTTStats) MinRTT() time.Duration        { return f.srtt }
func (f *round15FakeRTTStats) LatestRTT() time.Duration     { return f.srtt }
func (f *round15FakeRTTStats) SmoothedRTT() time.Duration   { return f.srtt }
func (f *round15FakeRTTStats) MeanDeviation() time.Duration { return 0 }
func (f *round15FakeRTTStats) MaxAckDelay() time.Duration   { return 0 }
func (f *round15FakeRTTStats) PTO(bool) time.Duration       { return f.srtt }
func (f *round15FakeRTTStats) UpdateRTT(_, _ time.Duration) {}
func (f *round15FakeRTTStats) SetMaxAckDelay(time.Duration) {}
func (f *round15FakeRTTStats) SetInitialRTT(time.Duration)  {}

func TestBBRv1OverflowAndEmptyCongestionEvent(t *testing.T) {
	bw := Bandwidth(1_000_000_000) // 1 Gbps
	got := bytesFromBandwidthAndTimeDelta(bw, 15*time.Second)
	want := congestion.ByteCount(1_875_000_000)
	if got != want {
		t.Fatalf("bytesFromBandwidthAndTimeDelta(1Gbps, 15s) = %d, want %d", got, want)
	}
	bdp := bdpFromRttAndBandwidth(15*time.Second, bw)
	if bdp != want {
		t.Fatalf("bdpFromRttAndBandwidth(15s, 1Gbps) = %d, want %d", bdp, want)
	}
	if bdpFromRttAndBandwidth(math.MaxInt64, math.MaxInt64) != math.MaxInt64 {
		t.Fatal("extreme BDP must saturate at math.MaxInt64")
	}
	if td := timeDeltaFromBytesAndBandwidth(math.MaxInt64, math.MaxInt64); td != 8*time.Second {
		t.Fatalf("timeDeltaFromBytesAndBandwidth(MaxInt64, MaxInt64) = %v, want %v", td, 8*time.Second)
	}

	now := time.Now()
	s := NewBbrSender(DefaultClock{}, 1200)
	s.SetRTTStatsProvider(&round15FakeRTTStats{srtt: 20 * time.Millisecond})
	s.OnPacketSent(now, 0, 1, 1200, true)
	// Empty event must not panic and must not evict in-flight packet 1 from sampler.
	s.OnCongestionEventEx(1200, now.Add(10*time.Millisecond), nil, nil)
	s.OnCongestionEventEx(
		1200,
		now.Add(20*time.Millisecond),
		[]congestion.AckedPacketInfo{{PacketNumber: 1, BytesAcked: 1200}},
		nil,
	)
	if s.sampler.TotalBytesAcked() != 1200 {
		t.Fatalf("empty OnCongestionEventEx evicted in-flight packet: totalBytesAcked = %d, want 1200", s.sampler.TotalBytesAcked())
	}
}
