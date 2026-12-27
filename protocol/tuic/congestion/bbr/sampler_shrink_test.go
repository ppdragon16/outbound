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

	// ACK all packets so bytesInFlight drops to 0. Within the idle cooldown the
	// ring stays warm to avoid burst-time grow/shrink thrash.
	s.OnCongestionEventEx(congestion.ByteCount(burst*1200), now.Add(20*time.Millisecond), acked, nil)

	present, cooldownCap := s.sampler.ConnectionStateMapStats()
	if present != 0 {
		t.Fatalf("after draining all in-flight packets: present=%d, want 0", present)
	}
	if cooldownCap != peakCap {
		t.Fatalf("expected sampler RingBuffer to stay warm within cooldown: peak=%d after=%d", peakCap, cooldownCap)
	}

	// An idle keepalive packet + ACK past the cooldown shrinks back to initial cap.
	idlePN := congestion.PacketNumber(burst)
	idleSend := now.Add(6 * time.Second)
	s.OnPacketSent(idleSend, 1200, idlePN, 1200, true)
	s.OnCongestionEventEx(1200, idleSend.Add(20*time.Millisecond), []congestion.AckedPacketInfo{{PacketNumber: idlePN, BytesAcked: 1200}}, nil)

	present, shrunkCap := s.sampler.ConnectionStateMapStats()
	if present != 0 {
		t.Fatalf("after cooldown idle ACK: present=%d, want 0", present)
	}
	if shrunkCap >= peakCap {
		t.Fatalf("expected sampler RingBuffer to shrink after cooldown: peak=%d after=%d", peakCap, shrunkCap)
	}
}
