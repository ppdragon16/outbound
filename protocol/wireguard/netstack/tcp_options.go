package netstack

import (
	"encoding/binary"
	"time"
)

const (
	tcpBaseHeaderLen = 20
	tcpMaxHeaderLen  = 60

	tcpFlagFIN uint8 = 1 << 0
	tcpFlagSYN uint8 = 1 << 1
	tcpFlagRST uint8 = 1 << 2
	tcpFlagPSH uint8 = 1 << 3
	tcpFlagACK uint8 = 1 << 4

	tcpOptEOL       uint8 = 0
	tcpOptNOP       uint8 = 1
	tcpOptMSS       uint8 = 2
	tcpOptWinScale  uint8 = 3
	tcpOptSACKPerm  uint8 = 4
	tcpOptSACK      uint8 = 5
	tcpOptTimestamp uint8 = 8

	// Default advertised window scale shift (7 -> scale 128 -> 2 MiB fits in ~16384 scaled units, up to 8 MiB).
	tcpWinScaleShift uint8 = 7
	tcpMaxWinScale   uint8 = 14

	tcpTimestampOptLen = 12 // NOP + NOP + Kind(8) + Len(10) + TSval(4) + TSecr(4)
	tcpMaxSACKBlocks   = 4
)

func seqBefore(a, b uint32) bool   { return int32(a-b) < 0 }
func seqBeforeEq(a, b uint32) bool { return int32(a-b) <= 0 }
func seqAfter(a, b uint32) bool    { return int32(a-b) > 0 }
func seqAfterEq(a, b uint32) bool  { return int32(a-b) >= 0 }

func seqMax(a, b uint32) uint32 {
	if seqAfter(a, b) {
		return a
	}
	return b
}

func seqMin(a, b uint32) uint32 {
	if seqBefore(a, b) {
		return a
	}
	return b
}

var tcpClockEpoch = time.Now()

func tcpNowTS() uint32 {
	return uint32(time.Since(tcpClockEpoch).Milliseconds())
}

type sackBlock struct {
	start uint32
	end   uint32
}

type parsedTCPOptions struct {
	hasMSS       bool
	mss          uint16
	hasWinScale  bool
	winScale     uint8
	sackPerm     bool
	hasTimestamp bool
	tsVal        uint32
	tsEcr        uint32
	sackBlocks   [tcpMaxSACKBlocks]sackBlock
	numSACK      int
}

func parseTCPOptions(opts []byte) parsedTCPOptions {
	var p parsedTCPOptions
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == tcpOptEOL {
			break
		}
		if kind == tcpOptNOP {
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		optLen := int(opts[i+1])
		if optLen < 2 || i+optLen > len(opts) {
			break
		}
		val := opts[i+2 : i+optLen]
		switch kind {
		case tcpOptMSS:
			if optLen == 4 {
				p.hasMSS = true
				p.mss = binary.BigEndian.Uint16(val)
			}
		case tcpOptWinScale:
			if optLen == 3 {
				ws := val[0]
				if ws > tcpMaxWinScale {
					ws = tcpMaxWinScale
				}
				p.hasWinScale = true
				p.winScale = ws
			}
		case tcpOptSACKPerm:
			if optLen == 2 {
				p.sackPerm = true
			}
		case tcpOptTimestamp:
			if optLen == 10 {
				p.hasTimestamp = true
				p.tsVal = binary.BigEndian.Uint32(val[0:4])
				p.tsEcr = binary.BigEndian.Uint32(val[4:8])
			}
		case tcpOptSACK:
			if (optLen-2)%8 == 0 {
				rem := tcpMaxSACKBlocks - p.numSACK
				if rem <= 0 {
					break
				}
				n := (optLen - 2) / 8
				if n > rem {
					n = rem
				}
				for b := range n {
					off := b * 8
					s := binary.BigEndian.Uint32(val[off : off+4])
					e := binary.BigEndian.Uint32(val[off+4 : off+8])
					if seqAfter(e, s) {
						p.sackBlocks[p.numSACK] = sackBlock{start: s, end: e}
						p.numSACK++
					}
				}
			}
		}
		i += optLen
	}
	return p
}

func defaultMSSFor(mtu int, isV4 bool) int {
	ipLen := ipv6HeaderLen
	minMSS := MinIPv6MTU - ipv6HeaderLen - tcpBaseHeaderLen
	if isV4 {
		ipLen = ipv4HeaderLen
		minMSS = MinIPv4MTU - ipv4HeaderLen - tcpBaseHeaderLen
	}
	mss := mtu - ipLen - tcpBaseHeaderLen
	if mss < minMSS {
		mss = minMSS
	}
	return mss
}

// encodeSYNOptions writes MSS (4) + SACKPerm (2) + NOP+WS (4) + NOP+NOP+TS (12) = 22 bytes, padded to 24 bytes.
func encodeSYNOptions(dst []byte, mss uint16, winScale uint8, tsVal uint32) int {
	return encodeSYNACKOptions(dst, mss, winScale, true, true, true, tsVal, 0)
}

// encodeSYNACKOptions writes SYN/SYN-ACK options, only echoing options negotiated with the peer.
func encodeSYNACKOptions(dst []byte, mss uint16, winScale uint8, wantWS, wantSACK, wantTS bool, tsVal, tsEcr uint32) int {
	i := 0
	// MSS
	dst[i], dst[i+1] = tcpOptMSS, 4
	binary.BigEndian.PutUint16(dst[i+2:i+4], mss)
	i += 4
	if wantSACK {
		dst[i], dst[i+1] = tcpOptSACKPerm, 2
		i += 2
	}
	if wantWS {
		dst[i] = tcpOptNOP
		dst[i+1], dst[i+2], dst[i+3] = tcpOptWinScale, 3, winScale
		i += 4
	}
	if wantTS {
		dst[i], dst[i+1] = tcpOptNOP, tcpOptNOP
		dst[i+2], dst[i+3] = tcpOptTimestamp, 10
		binary.BigEndian.PutUint32(dst[i+4:i+8], tsVal)
		binary.BigEndian.PutUint32(dst[i+8:i+12], tsEcr)
		i += 12
	}
	// Pad to 4-byte boundary.
	for i%4 != 0 {
		dst[i] = tcpOptEOL
		i++
	}
	return i
}

// encodeEstOptions writes optional Timestamp (12B) and up to 3 (with TS) or 4 (without TS) SACK blocks.
func encodeEstOptions(dst []byte, useTS bool, tsVal, tsEcr uint32, sacks []sackBlock) int {
	i := 0
	if useTS {
		dst[i], dst[i+1] = tcpOptNOP, tcpOptNOP
		dst[i+2], dst[i+3] = tcpOptTimestamp, 10
		binary.BigEndian.PutUint32(dst[i+4:i+8], tsVal)
		binary.BigEndian.PutUint32(dst[i+8:i+12], tsEcr)
		i += 12
	}
	maxBlocks := 4
	if useTS {
		maxBlocks = 3
	}
	n := len(sacks)
	if n > maxBlocks {
		n = maxBlocks
	}
	if n > 0 {
		dst[i], dst[i+1] = tcpOptNOP, tcpOptNOP
		dst[i+2] = tcpOptSACK
		dst[i+3] = uint8(2 + n*8)
		i += 4
		for b := range n {
			binary.BigEndian.PutUint32(dst[i:i+4], sacks[b].start)
			binary.BigEndian.PutUint32(dst[i+4:i+8], sacks[b].end)
			i += 8
		}
	}
	return i
}
