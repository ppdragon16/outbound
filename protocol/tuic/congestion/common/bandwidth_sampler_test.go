package common

import (
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/congestion"
)

func TestChooseA0PointDrainsAllButLastCandidate(t *testing.T) {
	s := NewBandwidthSampler(0)
	s.EnableOverestimateAvoidance()
	for i := 1; i <= 10; i++ {
		s.a0Candidates.PushBack(ackPoint{
			ackTimeNs:       int64(i) * int64(time.Millisecond),
			totalBytesAcked: congestion.ByteCount(i * 1000),
		})
	}
	var a0 ackPoint
	if !s.chooseA0Point(20000, &a0) {
		t.Fatal("chooseA0Point returned false")
	}
	if a0.totalBytesAcked != 10000 {
		t.Fatalf("a0.totalBytesAcked = %d, want 10000", a0.totalBytesAcked)
	}
	if got := s.a0Candidates.Len(); got != 1 {
		t.Fatalf("a0Candidates.Len() = %d after drain, want 1", got)
	}
	if got := s.a0Candidates.Front().totalBytesAcked; got != 10000 {
		t.Fatalf("remaining candidate totalBytesAcked = %d, want 10000", got)
	}
}
