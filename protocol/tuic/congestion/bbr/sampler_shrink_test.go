package bbr

import (
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/congestion"
)

func TestBBRv1DrainsAndShrinksSamplerOnIdle(t *testing.T) {
	now := time.Now()
	s := NewBbrSender(DefaultClock{}, 1200)
	s.SetRTTStatsProvider(&round15FakeRTTStats{srtt: 20 * time.Millisecond})

	const burst = 1024
	acked := make([]congestion.AckedPacketInfo, burst)
	for i := range burst {
		pn := congestion.PacketNumber(i)
		bytesInFlight := congestion.ByteCount((i + 1) * 1200)
		s.OnPacketSent(now.Add(time.Duration(i)*time.Microsecond), bytesInFlight, pn, 1200, true)
		acked[i] = congestion.AckedPacketInfo{PacketNumber: pn, BytesAcked: 1200}
	}

	present, peakCap := s.sampler.ConnectionStateMapStats()
	if present != burst || peakCap < burst {
		t.Fatalf("after burst: present=%d cap=%d, want present=%d cap>=%d", present, peakCap, burst, burst)
	}

	// ACK all packets so bytesInFlight drops to 0.
	s.OnCongestionEventEx(congestion.ByteCount(burst*1200), now.Add(20*time.Millisecond), acked, nil)

	present, shrunkCap := s.sampler.ConnectionStateMapStats()
	if present != 0 {
		t.Fatalf("after draining all in-flight packets: present=%d, want 0", present)
	}
	if shrunkCap >= peakCap {
		t.Fatalf("expected sampler RingBuffer to shrink on idle: peak=%d after=%d", peakCap, shrunkCap)
	}
}
