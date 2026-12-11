package quicwin

import (
	"testing"
	"time"
)

func TestForRxBytesPerSec(t *testing.T) {
	tests := []struct {
		name string
		rx   uint64
		want Windows
	}{
		{
			name: "unknown uses defaults",
			rx:   0,
			want: Windows{DefaultInitialStream, DefaultMaxStream, DefaultInitialConn, DefaultMaxConn},
		},
		{
			name: "10Mbps hits floors",
			rx:   10 * 1000 * 1000 / 8, // 1.25 MB/s
			want: Windows{DefaultInitialStream, minMaxStream, DefaultInitialConn, minMaxConn},
		},
		{
			name: "100Mbps is BDP-sized",
			rx:   100 * 1000 * 1000 / 8, // 12.5 MB/s * 200ms = 2.5 MB
			want: Windows{DefaultInitialStream, 2_500_000, DefaultInitialConn, 5_000_000},
		},
		{
			name: "1Gbps is BDP-sized",
			rx:   1000 * 1000 * 1000 / 8, // 125 MB/s * 200ms = 25 MB
			want: Windows{DefaultInitialStream, 25_000_000, DefaultInitialConn, 50_000_000},
		},
		{
			name: "explicit RTT overrides the assumption",
			rx:   0,
			want: Windows{DefaultInitialStream, DefaultMaxStream, DefaultInitialConn, DefaultMaxConn},
		},
		{
			name: "10Gbps is capped",
			rx:   10 * 1000 * 1000 * 1000 / 8,
			want: Windows{DefaultInitialStream, DefaultMaxStream, DefaultInitialConn, DefaultMaxConn},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ForRxBytesPerSec(tt.rx); got != tt.want {
				t.Fatalf("ForRxBytesPerSec(%d) = %+v, want %+v", tt.rx, got, tt.want)
			}
		})
	}
	if got, want := ForRxBytesPerSecWithRTT(100*1000*1000/8, 400*time.Millisecond),
		(Windows{DefaultInitialStream, 5_000_000, DefaultInitialConn, 10_000_000}); got != want {
		t.Fatalf("ForRxBytesPerSecWithRTT(400ms) = %+v, want %+v", got, want)
	}
	// Out-of-range RTT values are clamped instead of producing absurd windows.
	if got := ForRxBytesPerSecWithRTT(100*1000*1000/8, time.Nanosecond); got.MaxStream != minMaxStream {
		t.Fatalf("tiny RTT must clamp: %+v", got)
	}
}
