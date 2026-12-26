package common

import (
	"math"
	"time"
)

// DeadlineUnixNano converts a net.Conn deadline to Unix nanoseconds for
// atomic.Int64 storage. A zero time (deadline disabled) maps to 0; timestamps
// at or before the Unix epoch (including pre-1678 dates where UnixNano wraps)
// clamp to 1 so they stay expired, and far-future timestamps beyond int64
// UnixNano range (>2262) clamp to math.MaxInt64 so they never wrap negative
// and expire early.
func DeadlineUnixNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	const maxSec = math.MaxInt64 / int64(time.Second)
	const maxNsec = math.MaxInt64 % int64(time.Second)
	sec := t.Unix()
	if sec < 0 || (sec == 0 && t.Nanosecond() <= 0) {
		return 1
	}
	if sec > maxSec || (sec == maxSec && int64(t.Nanosecond()) >= maxNsec) {
		return math.MaxInt64
	}
	return t.UnixNano()
}
