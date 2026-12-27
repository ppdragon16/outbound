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
	cachedBW         congestion.ByteCount
	cachedMaxBurst   congestion.ByteCount
}

func NewPacer(getBandwidth func() congestion.ByteCount) *Pacer {
	p := &Pacer{
		budgetAtLastSent: maxBurstPackets * congestion.InitialPacketSizeIPv4,
		maxDatagramSize:  congestion.InitialPacketSizeIPv4,
		getBandwidth:     getBandwidth,
	}
	return p
}

func (p *Pacer) cachedMaxBurstSize(bw congestion.ByteCount) congestion.ByteCount {
	if bw == p.cachedBW && p.cachedMaxBurst > 0 {
		return p.cachedMaxBurst
	}
	mb := p.maxBurstSize(bw)
	p.cachedBW = bw
	p.cachedMaxBurst = mb
	return mb
}

// HasBudget reports whether at least minSize bytes of pacing budget are
// available at now without computing maxBurstSize on the common fast path.
func (p *Pacer) HasBudget(now time.Time, minSize congestion.ByteCount) bool {
	if p.budgetAtLastSent >= minSize {
		return true
	}
	if p.lastSentTime.IsZero() {
		return true
	}
	bw := p.getBandwidth()
	if bw <= 0 {
		return false
	}
	dt := now.Sub(p.lastSentTime)
	if dt <= 0 {
		return false
	}
	hi, lo := bits.Mul64(uint64(bw), uint64(dt))
	const nsPerSec = uint64(time.Second)
	if hi >= nsPerSec {
		return true
	}
	added, _ := bits.Div64(hi, lo, nsPerSec)
	if added > math.MaxInt64 || p.budgetAtLastSent > math.MaxInt64-congestion.ByteCount(added) {
		return true
	}
	return p.budgetAtLastSent+congestion.ByteCount(added) >= minSize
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
	maxBurst := p.cachedMaxBurstSize(bw)
	if p.lastSentTime.IsZero() {
		return maxBurst
	}
	dt := now.Sub(p.lastSentTime)
	if dt <= 0 || bw <= 0 {
		return min(maxBurst, p.budgetAtLastSent)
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
	return min(maxBurst, p.budgetAtLastSent+congestion.ByteCount(added))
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
	return max(congestion.ByteCount(q), minBurst)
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
	return p.lastSentTime.Add(max(congestion.MinPacingDelay, delay))
}

func (p *Pacer) SetMaxDatagramSize(s congestion.ByteCount) {
	p.maxDatagramSize = s
	p.cachedMaxBurst = 0
}
