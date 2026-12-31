package protocol

import (
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/daeuniverse/outbound/common/ech"
)

type Header struct {
	ProxyAddress string
	// QuicRxBytesPerSec is the declared receive bandwidth (bytes/s) of the
	// underlying link, used by QUIC outbounds to size their receive windows.
	// 0 means "unknown" (use the protocol defaults).
	QuicRxBytesPerSec uint64
	// QuicRxRTT is the RTT assumption used to convert QuicRxBytesPerSec into a
	// BDP-sized window. 0 means "use the default" (200ms).
	QuicRxRTT time.Duration
	SNI       string
	Feature1  any
	Feature2  any
	TlsConfig *utls.Config
	ECH       ech.Options
	Cipher    string
	User      string
	Password  string
	Flags     Flags
}

type Flags uint64

const (
	Flags_VMess_UsePacketAddr = 1 << iota
	Flags_VLess_TcpMux
	Flags_VLess_UseXUDP
	Flags_VLess_UsePacketAddr
)

const (
	Flags_Tuic_UdpRelayModeQuic = 1 << iota
)

// Flags_Quic_PreferV2 asks QUIC-based outbounds (tuic, juicity, masque) to
// offer QUIC v2 (RFC 9369) in their first packet, keeping v1 in the version
// list for negotiation fallback. Without it the QUIC stack keeps its default
// order (v1 first), so the 0x00000001 wire pattern stays untouched.
//
// The value is explicit because the iota groups above reuse the same bit space.
const Flags_Quic_PreferV2 Flags = 1 << 8

// Flags_Quic_ZeroRTT opts a QUIC-based outbound into TLS session resumption
// with 0-RTT: the client keeps a session cache and dials with DialEarly, so a
// reconnecting connection resumes from the ticket the server issued. Only
// meaningful for protocols whose first request tolerates (or, like tuic, is
// deferred until after the handshake anyway); early data is replayable, so it
// stays opt-in per link.
const Flags_Quic_ZeroRTT Flags = 1 << 9
