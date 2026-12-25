package bbr

import (
	"math"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/congestion"
)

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

	s := NewBbrSender(DefaultClock{}, 1200)
	// Must not panic when both ackedPackets and lostPackets are empty.
	s.OnCongestionEventEx(0, time.Now(), nil, nil)
}
