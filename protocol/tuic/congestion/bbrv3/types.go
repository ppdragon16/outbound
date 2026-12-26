package bbrv3

import (
	"net"
	"time"

	"github.com/daeuniverse/outbound/protocol/tuic/congestion/common"
	"github.com/daeuniverse/quic-go/congestion"
)

type (
	Bandwidth                                                   = common.Bandwidth
	Clock                                                       = common.Clock
	DefaultClock                                                = common.DefaultClock
	RingBuffer[T any]                                           = common.RingBuffer[T]
	WindowedFilterValue                                         = common.WindowedFilterValue
	WindowedFilterTime                                          = common.WindowedFilterTime
	WindowedFilter[V WindowedFilterValue, T WindowedFilterTime] = common.WindowedFilter[V, T]
	roundTripCount                                              = common.RoundTripCount
	sendTimeState                                               = common.SendTimeState
	bandwidthSampler                                            = common.BandwidthSampler
	connectionStateOnSentPacket                                 = common.ConnectionStateOnSentPacket
)

const (
	infBandwidth        = common.InfBandwidth
	infRTT              = common.InfRTT
	BitsPerSecond       = common.BitsPerSecond
	BytesPerSecond      = common.BytesPerSecond
	invalidPacketNumber = common.InvalidPacketNumber
)

func BandwidthFromDelta(bytes congestion.ByteCount, delta time.Duration) Bandwidth {
	return common.BandwidthFromDelta(bytes, delta)
}

func bytesFromBandwidthAndTimeDelta(bandwidth Bandwidth, delta time.Duration) congestion.ByteCount {
	return common.BytesFromBandwidthAndTimeDelta(bandwidth, delta)
}

func timeDeltaFromBytesAndBandwidth(bytes congestion.ByteCount, bandwidth Bandwidth) time.Duration {
	return common.TimeDeltaFromBytesAndBandwidth(bytes, bandwidth)
}

func GetInitialPacketSize(addr net.Addr) congestion.ByteCount {
	return common.GetInitialPacketSize(addr)
}
