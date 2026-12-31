package smux

import (
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
)

const (
	ProtocolSmux  byte = 0
	ProtocolYAMux byte = 1
	ProtocolH2Mux byte = 2
)

const (
	Version0 byte = 0
	Version1 byte = 1
)

const (
	flagUDP        = 0b01
	flagAddr       = 0b10
	statusSuccess  = 0
	statusError    = 1
	muxDestination = "sp.mux.sing-box.arpa:444"
)

// ParseProtocol resolves a sing-mux protocol name into its wire protocol ID.
// Empty string defaults to ProtocolSmux for backwards compatibility.
func ParseProtocol(name string) (byte, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "smux":
		return ProtocolSmux, nil
	case "yamux":
		return ProtocolYAMux, nil
	case "h2mux":
		return ProtocolH2Mux, nil
	default:
		return 0, fmt.Errorf("smux: unsupported protocol %q (supported: smux, yamux, h2mux)", name)
	}
}

// ProtocolName returns the canonical name for a sing-mux protocol ID.
func ProtocolName(proto byte) string {
	switch proto {
	case ProtocolYAMux:
		return "yamux"
	case ProtocolH2Mux:
		return "h2mux"
	default:
		return "smux"
	}
}

func encodeMuxRequest(proto byte, padding bool) []byte {
	if !padding {
		return []byte{Version0, proto}
	}
	padLen := 256 + rand.IntN(512)
	buf := make([]byte, 5+padLen)
	buf[0] = Version1
	buf[1] = proto
	buf[2] = 1 // padding enabled
	binary.BigEndian.PutUint16(buf[3:5], uint16(padLen))
	return buf
}

func readMuxRequest(r io.Reader) (version, proto byte, padding bool, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, false, err
	}
	version, proto = hdr[0], hdr[1]
	if version != Version0 && version != Version1 {
		return 0, 0, false, fmt.Errorf("smux: unsupported version %d", version)
	}
	if version == Version1 {
		var flag [1]byte
		if _, err = io.ReadFull(r, flag[:]); err != nil {
			return 0, 0, false, err
		}
		padding = flag[0] != 0
		if padding {
			var lenBuf [2]byte
			if _, err = io.ReadFull(r, lenBuf[:]); err != nil {
				return 0, 0, false, err
			}
			padLen := int(binary.BigEndian.Uint16(lenBuf[:]))
			if padLen > 0 {
				if _, err = io.CopyN(io.Discard, r, int64(padLen)); err != nil {
					return 0, 0, false, err
				}
			}
		}
	}
	return version, proto, padding, nil
}
