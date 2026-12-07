package shadowsocks_2022

import (
	"math"
	"time"

	"github.com/daeuniverse/outbound/ciphers"
)

// timestampInWindow reports whether a header timestamp is fresh. SIP022 defines
// a two-sided window: a far-future timestamp is as stale as an old one, and
// accepting it would widen the replay window to the whole future. The unsigned
// value is range-checked before conversion so a hostile header cannot wrap into
// a negative int64 and land back inside the window.
func timestampInWindow(ts uint64, now time.Time) bool {
	if ts > math.MaxInt64 {
		return false
	}
	t := time.Unix(int64(ts), 0)
	return !t.Before(now.Add(-ciphers.TimestampTolerance)) &&
		!t.After(now.Add(ciphers.TimestampTolerance))
}
