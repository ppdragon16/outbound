package common

import (
	"github.com/daeuniverse/outbound/protocol/tuic/congestion"
	"github.com/daeuniverse/quic-go"
)

// SetCongestionController wires the configured congestion controller into the
// QUIC connection. Unset or unrecognized controllers default to BBRv3 (the
// draft-ietf-ccwg-bbr-06 implementation in protocol/tuic/congestion/bbrv3);
// "bbr" explicitly restores the previous stable default (Chromium-lineage
// BBRv1). "brutal" uses cwnd as the target bandwidth in bytes per second
// (community convention shared with sing-box and the tuic brutal forks); when
// it is zero the connection falls back to BBRv3.
func SetCongestionController(quicConn quic.Connection, cc string, cwnd uint64) {
	switch cc {
	case "bbr":
		congestion.UseBBR(quicConn)
	case "brutal":
		if cwnd == 0 {
			congestion.UseBBRV3(quicConn)
			return
		}
		congestion.UseBrutal(quicConn, cwnd)
	default:
		congestion.UseBBRV3(quicConn)
	}
}
