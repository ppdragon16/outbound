package bbr

import (
	"testing"
	"time"

	"github.com/daeuniverse/outbound/protocol/tuic/congestion/common"
)

type round14FakeClock struct{ now time.Time }

func (c *round14FakeClock) Now() time.Time { return c.now }

func TestBbrOnPacketSentPriorInFlightAndExtraAcked(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewBbrSender(&round14FakeClock{now: now}, 1200)

	// ACK-only (non-retransmittable) packet when idle must NOT set exitingQuiescence.
	s.OnPacketSent(now, 0, 1, 40, false)
	if s.exitingQuiescence {
		t.Fatal("ACK-only packet spuriously set exitingQuiescence")
	}

	// quic-go passes post-send bytesInFlight == bytes on first retransmittable packet.
	s.OnPacketSent(now, 1200, 2, 1200, true)
	if !s.exitingQuiescence {
		t.Fatal("first retransmittable packet with bytesInFlight==bytes must set exitingQuiescence")
	}
	entry := s.sampler.GetConnectionStateEntry(2)
	if entry == nil || entry.SendTimeState.BytesInFlight != 1200 {
		t.Fatalf("sampler bytesInFlight = %+v, want 1200", entry)
	}

	tr := common.NewMaxAckHeightTracker(10)
	tr.Update(Bandwidth(1_000_000)*BytesPerSecond, false, 1, 1, 1, now, 2000)
	extra := tr.Update(Bandwidth(1_000_000)*BytesPerSecond, false, 2, 2, 2, now.Add(time.Millisecond), 5000)
	if extra != 6000 || tr.Get() != 6000 {
		t.Fatalf("extra=%d Get()=%d, want 6000/6000", extra, tr.Get())
	}
}
