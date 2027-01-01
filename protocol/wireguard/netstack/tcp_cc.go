package netstack

import (
	"math"
	"time"
)

const (
	cubicC       = 0.4
	cubicBeta    = 0.7
	cubicFastCvg = 0.85

	rtoInit = 1 * time.Second
	rtoMin  = 200 * time.Millisecond
	rtoMax  = 60 * time.Second
)

// cubicCC implements RFC 8312 CUBIC congestion control with IW10 and TCP-friendly floor.
type cubicCC struct {
	mss         int
	cwnd        float64
	ssthresh    float64
	wMax        float64
	wLastMax    float64
	epochStart  time.Time
	originPoint float64
	k           float64
	wTCP        float64
	minRTT      time.Duration
	lastSend    time.Time
}

func newCubicCC(mss int) cubicCC {
	return cubicCC{
		mss:      mss,
		cwnd:     float64(10 * mss), // RFC 6928 IW10
		ssthresh: math.MaxFloat64,
	}
}

// maybeRestartIdle resets cwnd toward IW10 after an idle period exceeding RTO (RFC 5681 §4.1).
func (c *cubicCC) maybeRestartIdle(now time.Time, rto time.Duration) {
	if c.lastSend.IsZero() || rto <= 0 || now.Sub(c.lastSend) <= rto {
		return
	}
	iw := float64(10 * c.mss)
	if c.cwnd > iw {
		c.cwnd = iw
	}
	c.epochStart = time.Time{}
}

func (c *cubicCC) setMSS(mss int) {
	if mss <= 0 {
		return
	}
	c.mss = mss
	minCwnd := float64(2 * mss)
	if c.cwnd < minCwnd {
		c.cwnd = minCwnd
	}
}

func (c *cubicCC) window() int {
	w := int(c.cwnd)
	if w < c.mss {
		return c.mss
	}
	return w
}

func (c *cubicCC) onACK(ackedBytes int, rtt time.Duration, now time.Time) {
	if ackedBytes <= 0 {
		return
	}
	if rtt > 0 && (c.minRTT == 0 || rtt < c.minRTT) {
		c.minRTT = rtt
	}
	fmss := float64(c.mss)
	if c.cwnd < c.ssthresh {
		// Slow start: grow by min(ackedBytes, 2*mss) per ACK (RFC 3465 ABC cap).
		inc := float64(ackedBytes)
		if cap := 2 * fmss; inc > cap {
			inc = cap
		}
		c.cwnd += inc
		if c.cwnd > float64(tcpSendBufMax) {
			c.cwnd = float64(tcpSendBufMax)
		}
		return
	}

	// Congestion avoidance (RFC 8312 §4.1-4.3).
	if c.epochStart.IsZero() {
		c.epochStart = now
		wCwnd := c.cwnd / fmss
		if wCwnd < c.wMax {
			c.k = math.Cbrt((c.wMax - wCwnd) / cubicC)
			c.originPoint = c.wMax
		} else {
			c.k = 0
			c.originPoint = wCwnd
		}
		c.wTCP = wCwnd
	}

	rttSec := c.minRTT.Seconds()
	if rttSec <= 0 {
		rttSec = 0.05
	}
	t := now.Sub(c.epochStart).Seconds() + rttSec
	offs := t - c.k
	wCubic := cubicC*offs*offs*offs + c.originPoint

	// TCP-friendly Reno estimate (RFC 8312 §4.2).
	wCwnd := c.cwnd / fmss
	c.wTCP += (3.0 * (1.0 - cubicBeta) / (1.0 + cubicBeta)) * (float64(ackedBytes) / c.cwnd)
	target := wCubic
	if c.wTCP > target {
		target = c.wTCP
	}
	if target > wCwnd {
		c.cwnd += fmss * (target - wCwnd) / wCwnd
	} else {
		c.cwnd += fmss * 0.01 / wCwnd
	}
	if c.cwnd > float64(tcpSendBufMax) {
		c.cwnd = float64(tcpSendBufMax)
	}
}

func (c *cubicCC) onLoss(now time.Time) {
	fmss := float64(c.mss)
	wCwnd := c.cwnd / fmss
	if wCwnd < c.wLastMax {
		// Fast convergence (RFC 8312 §4.6).
		c.wLastMax = wCwnd
		c.wMax = wCwnd * cubicFastCvg
	} else {
		c.wLastMax = wCwnd
		c.wMax = wCwnd
	}
	c.epochStart = time.Time{}
	ssth := c.cwnd * cubicBeta
	if min := 2 * fmss; ssth < min {
		ssth = min
	}
	c.ssthresh = ssth
	c.cwnd = ssth
}

func (c *cubicCC) onTimeout() {
	fmss := float64(c.mss)
	wCwnd := c.cwnd / fmss
	c.wLastMax = wCwnd
	c.wMax = wCwnd
	c.epochStart = time.Time{}
	ssth := c.cwnd * 0.5
	if min := 2 * fmss; ssth < min {
		ssth = min
	}
	c.ssthresh = ssth
	c.cwnd = fmss
}

// rtoEstimator implements RFC 6298 SRTT/RTTVAR/RTO calculation.
type rtoEstimator struct {
	initialized bool
	srtt        time.Duration
	rttvar      time.Duration
	rto         time.Duration
	backoff     int
}

func newRTOEstimator() rtoEstimator {
	return rtoEstimator{rto: rtoInit}
}

func (r *rtoEstimator) sample(rtt time.Duration) {
	if rtt <= 0 {
		return
	}
	if !r.initialized {
		r.initialized = true
		r.srtt = rtt
		r.rttvar = rtt / 2
	} else {
		diff := r.srtt - rtt
		if diff < 0 {
			diff = -diff
		}
		r.rttvar = (3*r.rttvar + diff) / 4
		r.srtt = (7*r.srtt + rtt) / 8
	}
	rto := r.srtt + max(4*r.rttvar, 10*time.Millisecond)
	if rto < rtoMin {
		rto = rtoMin
	}
	if rto > rtoMax {
		rto = rtoMax
	}
	r.rto = rto
	r.backoff = 0
}

func (r *rtoEstimator) current() time.Duration {
	rto := r.rto
	for range r.backoff {
		rto *= 2
		if rto >= rtoMax {
			return rtoMax
		}
	}
	return rto
}

func (r *rtoEstimator) bumpBackoff() {
	if r.backoff < 10 {
		r.backoff++
	}
}
