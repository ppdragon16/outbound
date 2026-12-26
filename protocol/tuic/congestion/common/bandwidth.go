package common

import (
	"math"
	"math/bits"
	"net"
	"time"

	"github.com/daeuniverse/quic-go/congestion"
)

const (
	InfBandwidth = Bandwidth(math.MaxUint64)
	InfRTT       = time.Duration(math.MaxInt64)
)

// Bandwidth of a connection
type Bandwidth uint64

const (
	// BitsPerSecond is 1 bit per second
	BitsPerSecond Bandwidth = 1
	// BytesPerSecond is 1 byte per second
	BytesPerSecond = 8 * BitsPerSecond
)

// BandwidthFromDelta calculates the bandwidth from a number of bytes and a time delta
func BandwidthFromDelta(bytes congestion.ByteCount, delta time.Duration) Bandwidth {
	return Bandwidth(bytes) * Bandwidth(time.Second) / Bandwidth(delta) * BytesPerSecond
}

// BytesFromBandwidthAndTimeDelta calculates bytes transferred at bandwidth (bps) over delta.
func BytesFromBandwidthAndTimeDelta(bandwidth Bandwidth, delta time.Duration) congestion.ByteCount {
	if bandwidth <= 0 || delta <= 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(bandwidth), uint64(delta))
	const denom = uint64(time.Second) * uint64(BytesPerSecond)
	if hi >= denom {
		return math.MaxInt64
	}
	q, _ := bits.Div64(hi, lo, denom)
	if q > math.MaxInt64 {
		return math.MaxInt64
	}
	return congestion.ByteCount(q)
}

// TimeDeltaFromBytesAndBandwidth calculates the duration required to send bytes at bandwidth (bps).
func TimeDeltaFromBytesAndBandwidth(bytes congestion.ByteCount, bandwidth Bandwidth) time.Duration {
	if bytes <= 0 || bandwidth <= 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(bytes), uint64(time.Second)*uint64(BytesPerSecond))
	denom := uint64(bandwidth)
	if hi >= denom {
		return time.Duration(math.MaxInt64)
	}
	q, _ := bits.Div64(hi, lo, denom)
	if q > math.MaxInt64 {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(q)
}

// GetInitialPacketSize returns the initial QUIC packet size for addr.
func GetInitialPacketSize(addr net.Addr) congestion.ByteCount {
	if udpAddr, ok := addr.(*net.UDPAddr); ok {
		if udpAddr.IP.To4() != nil {
			return congestion.InitialPacketSizeIPv4
		}
		return congestion.InitialPacketSizeIPv6
	}
	return congestion.MinInitialPacketSize
}
