package common

import (
	"testing"
	"time"

	"github.com/daeuniverse/quic-go/congestion"
)

func TestPacerOverflowAndZeroBandwidth(t *testing.T) {
	bw := congestion.ByteCount(1_000_000_000) // 1 GB/s
	p := NewPacer(func() congestion.ByteCount { return bw })
	t0 := time.Now()
	p.SentPacket(t0, p.maxDatagramSize)

	// 15s idle at 1 GB/s overflows int64 if bw*dt is multiplied directly.
	b := p.Budget(t0.Add(15 * time.Second))
	wantMax := p.maxBurstSize(bw)
	if b != wantMax {
		t.Fatalf("Budget after 15s idle = %d, want maxBurst %d", b, wantMax)
	}

	// Backward clock jump must not subtract budget.
	p.SentPacket(t0.Add(20*time.Second), p.maxDatagramSize)
	before := p.budgetAtLastSent
	if got := p.Budget(t0.Add(19 * time.Second)); got != before {
		t.Fatalf("Budget on negative dt = %d, want %d", got, before)
	}

	// Zero bandwidth must not divide by zero or wrap TimeUntilSend into the past.
	bw = 0
	p.budgetAtLastSent = 0
	next := p.TimeUntilSend()
	if !next.After(p.lastSentTime) {
		t.Fatalf("TimeUntilSend with bw=0 returned %v <= lastSentTime %v", next, p.lastSentTime)
	}
}
