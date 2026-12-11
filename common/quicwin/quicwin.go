// Package quicwin sizes QUIC receive windows from a declared receive
// bandwidth.
//
// The receive window is the credit we grant the peer: it bounds how many bytes
// the server may send before our consumer reads them, i.e. how much we may
// have to buffer when the local client is slower than the proxy. Sizing it
// from a bandwidth target keeps that commitment proportional to the link:
//
//	window ~= bandwidth * RTT
//
// The declared bandwidth comes from the dialer's BandwidthMaxRx option (or the
// protocol's own bandwidth parameter). RTT is assumed (see AssumedRTT) because
// the window has to be part of the QUIC config before the handshake, when no
// RTT sample exists yet; a too-small assumption only caps throughput at
// window/RTT, a too-large one merely raises the worst-case buffering bound.
package quicwin

import "time"

const (
	// AssumedRTT is the path RTT used to convert a bandwidth target into a
	// BDP-sized window. 200ms covers most intercontinental proxy paths; the
	// per-connection autotuner still grows the window beyond the initial
	// value up to the computed maximum when the consumer keeps up.
	AssumedRTT = 200 * time.Millisecond

	// Window defaults when no bandwidth is declared, and the initial windows
	// used in every case (small enough that an idle/slow client does not
	// reserve megabytes of potential buffering).
	DefaultInitialStream = 512 << 10
	DefaultInitialConn   = 1 << 20
	DefaultMaxStream     = 32 << 20
	DefaultMaxConn       = 64 << 20

	// Floors for the computed maxima: a link slower than ~10Mbps still gets
	// some headroom for ACK/pacing jitter.
	minMaxStream = 2 << 20
	minMaxConn   = 4 << 20
)

// Windows is a set of receive-window values for a QUIC config.
type Windows struct {
	InitialStream uint64
	MaxStream     uint64
	InitialConn   uint64
	MaxConn       uint64
}

// ForRxBytesPerSec returns windows for a declared receive bandwidth in bytes
// per second, using the default AssumedRTT. rx == 0 means "unknown": the
// package defaults are returned.
func ForRxBytesPerSec(rx uint64) Windows {
	return ForRxBytesPerSecWithRTT(rx, 0)
}

// ForRxBytesPerSecWithRTT is ForRxBytesPerSec with an explicit RTT estimate.
// A non-positive rtt falls back to AssumedRTT; values outside [10ms, 2s] are
// clamped so a typo cannot produce an absurd window.
func ForRxBytesPerSecWithRTT(rx uint64, rtt time.Duration) Windows {
	if rtt <= 0 {
		rtt = AssumedRTT
	}
	rtt = min(max(rtt, 10*time.Millisecond), 2*time.Second)
	if rx == 0 {
		return Windows{
			InitialStream: DefaultInitialStream,
			MaxStream:     DefaultMaxStream,
			InitialConn:   DefaultInitialConn,
			MaxConn:       DefaultMaxConn,
		}
	}
	bdp := int64(float64(rx) * rtt.Seconds())
	maxStream := uint64(clamp(bdp, minMaxStream, DefaultMaxStream))
	maxConn := uint64(clamp(2*bdp, minMaxConn, DefaultMaxConn))
	if maxConn < maxStream {
		maxConn = maxStream
	}
	return Windows{
		InitialStream: min(DefaultInitialStream, maxStream),
		MaxStream:     maxStream,
		InitialConn:   min(DefaultInitialConn, maxConn),
		MaxConn:       maxConn,
	}
}

func clamp(v, lo, hi int64) int64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
