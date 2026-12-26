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
	packetNumberIndexedQueue[T any]                             = common.PacketNumberIndexedQueue[T]
)

const (
	infBandwidth        = common.InfBandwidth
	BitsPerSecond       = common.BitsPerSecond
	BytesPerSecond      = common.BytesPerSecond
	invalidPacketNumber = common.InvalidPacketNumber
)

func BandwidthFromDelta(bytes congestion.ByteCount, delta time.Duration) Bandwidth {
	return common.BandwidthFromDelta(bytes, delta)
}

func GetInitialPacketSize(addr net.Addr) congestion.ByteCount {
	return common.GetInitialPacketSize(addr)
}
