package common

import (
	"math"
	"math/bits"
	"time"

	"github.com/daeuniverse/quic-go/congestion"
)

const (
	maxBurstPackets = 10
)

// Pacer implements a token bucket pacing algorithm.
type Pacer struct {
	budgetAtLastSent congestion.ByteCount
	maxDatagramSize  congestion.ByteCount
	lastSentTime     time.Time
	getBandwidth     func() congestion.ByteCount // in bytes/s
}

func NewPacer(getBandwidth func() congestion.ByteCount) *Pacer {
	p := &Pacer{
		budgetAtLastSent: maxBurstPackets * congestion.InitialPacketSizeIPv4,
		maxDatagramSize:  congestion.InitialPacketSizeIPv4,
		getBandwidth:     getBandwidth,
	}
	return p
}

func (p *Pacer) SentPacket(sendTime time.Time, size congestion.ByteCount) {
	budget := p.Budget(sendTime)
	if size > budget {
		p.budgetAtLastSent = 0
	} else {
		p.budgetAtLastSent = budget - size
	}
	p.lastSentTime = sendTime
}

func (p *Pacer) Budget(now time.Time) congestion.ByteCount {
	bw := p.getBandwidth()
	maxBurst := p.maxBurstSize(bw)
	if p.lastSentTime.IsZero() {
		return maxBurst
	}
	dt := now.Sub(p.lastSentTime)
	if dt <= 0 || bw <= 0 {
		return minByteCount(maxBurst, p.budgetAtLastSent)
	}
	hi, lo := bits.Mul64(uint64(bw), uint64(dt))
	const nsPerSec = uint64(time.Second)
	if hi >= nsPerSec {
		return maxBurst
	}
	added, _ := bits.Div64(hi, lo, nsPerSec)
	if added > math.MaxInt64 || p.budgetAtLastSent > math.MaxInt64-congestion.ByteCount(added) {
		return maxBurst
	}
	return minByteCount(maxBurst, p.budgetAtLastSent+congestion.ByteCount(added))
}

func (p *Pacer) maxBurstSize(bw congestion.ByteCount) congestion.ByteCount {
	minBurst := maxBurstPackets * p.maxDatagramSize
	if bw <= 0 {
		return minBurst
	}
	burstWindow := uint64((congestion.MinPacingDelay + time.Millisecond).Nanoseconds())
	hi, lo := bits.Mul64(burstWindow, uint64(bw))
	const nsPerSec = uint64(time.Second)
	if hi >= nsPerSec {
		return math.MaxInt64
	}
	q, _ := bits.Div64(hi, lo, nsPerSec)
	if q > math.MaxInt64 {
		return math.MaxInt64
	}
	return maxByteCount(congestion.ByteCount(q), minBurst)
}

// TimeUntilSend returns when the next packet should be sent.
// It returns the zero value of time.Time if a packet can be sent immediately.
func (p *Pacer) TimeUntilSend() time.Time {
	if p.budgetAtLastSent >= p.maxDatagramSize {
		return time.Time{}
	}
	bw := p.getBandwidth()
	if bw <= 0 {
		return p.lastSentTime.Add(congestion.MinPacingDelay)
	}
	delayNs := math.Ceil(float64(p.maxDatagramSize-p.budgetAtLastSent) * 1e9 / float64(bw))
	var delay time.Duration
	if delayNs >= float64(math.MaxInt64) || math.IsNaN(delayNs) {
		delay = time.Second
	} else {
		delay = time.Duration(delayNs) * time.Nanosecond
	}
	return p.lastSentTime.Add(maxDuration(congestion.MinPacingDelay, delay))
}

func (p *Pacer) SetMaxDatagramSize(s congestion.ByteCount) {
	p.maxDatagramSize = s
}

func maxByteCount(a, b congestion.ByteCount) congestion.ByteCount {
	if a < b {
		return b
	}
	return a
}

func minByteCount(a, b congestion.ByteCount) congestion.ByteCount {
	if a < b {
		return a
	}
	return b
}

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}
