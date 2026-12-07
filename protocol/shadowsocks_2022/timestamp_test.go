package shadowsocks_2022

import (
	"math"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/ciphers"
)

// TestTimestampInWindow pins the two-sided replay window. The old check only
// rejected old timestamps, so a header dated far in the future passed; and an
// unsigned value above MaxInt64 must not wrap into a negative time.Time that
// happens to land inside the window.
func TestTimestampInWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	tolerance := int64(ciphers.TimestampTolerance / time.Second)
	in := func(offset time.Duration) uint64 { return uint64(now.Add(offset).Unix()) }

	for _, tt := range []struct {
		name string
		ts   uint64
		want bool
	}{
		{name: "now", ts: in(0), want: true},
		{name: "just inside past", ts: in(-time.Duration(tolerance) * time.Second), want: true},
		{name: "just inside future", ts: in(time.Duration(tolerance) * time.Second), want: true},
		{name: "too old", ts: in(-time.Duration(tolerance+1) * time.Second), want: false},
		{name: "too far future", ts: in(time.Duration(tolerance+1) * time.Second), want: false},
		{name: "future year", ts: in(365 * 24 * time.Hour), want: false},
		{name: "above max int64", ts: math.MaxUint64, want: false},
		{name: "zero", ts: 0, want: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := timestampInWindow(tt.ts, now); got != tt.want {
				t.Fatalf("timestampInWindow(%d) = %v, want %v", tt.ts, got, tt.want)
			}
		})
	}
}
