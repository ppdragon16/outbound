package tuic

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/quic-go"
)

type datagramPrefixSender interface {
	SendDatagramWithPrefix(prefix, p []byte) error
}

// writePacketHeaderInto serializes the TUIC packet header (without payload)
// into buf (must be at least PacketOverHead bytes) and returns the header slice.
func writePacketHeaderInto(buf []byte, connId, pktId uint16, fragTotal, fragId uint8, payloadLen uint16, addr netip.AddrPort) []byte {
	var addrType byte
	var ip4 [4]byte
	var ip6 [16]byte
	var addrRaw []byte
	ip := addr.Addr().Unmap()
	if ip.Is4() {
		addrType = AtypIPv4
		ip4 = ip.As4()
		addrRaw = ip4[:]
	} else {
		addrType = AtypIPv6
		ip6 = ip.As16()
		addrRaw = ip6[:]
	}
	off := 0
	buf[off] = Ver5
	off++
	buf[off] = byte(PacketType)
	off++
	binary.BigEndian.PutUint16(buf[off:], connId)
	off += 2
	binary.BigEndian.PutUint16(buf[off:], pktId)
	off += 2
	buf[off] = fragTotal
	off++
	buf[off] = fragId
	off++
	binary.BigEndian.PutUint16(buf[off:], payloadLen)
	off += 2
	buf[off] = addrType
	off++
	copy(buf[off:], addrRaw)
	off += len(addrRaw)
	binary.BigEndian.PutUint16(buf[off:], addr.Port())
	off += 2
	return buf[:off]
}

// writePacketHeaderAddrNoneInto writes an ATYP_NONE header (11 bytes).
func writePacketHeaderAddrNoneInto(buf []byte, connId, pktId uint16, fragTotal, fragId uint8, payloadLen uint16) []byte {
	buf[0] = Ver5
	buf[1] = byte(PacketType)
	binary.BigEndian.PutUint16(buf[2:], connId)
	binary.BigEndian.PutUint16(buf[4:], pktId)
	buf[6] = fragTotal
	buf[7] = fragId
	binary.BigEndian.PutUint16(buf[8:], payloadLen)
	buf[10] = AtypNone
	return buf[:11]
}

// buildPacketBuf builds a complete tuic packet (header + payload) into a pooled []byte.
// Wire format:
//
//	[VER(1)][TYPE(1)][ASSOC_ID(2)][PKT_ID(2)][FRAG_TOTAL(1)][FRAG_ID(1)][SIZE(2)]
//	[ADDR_TYPE(1)][ADDR(var)][PORT(2)][DATA(var)]
func buildPacketBuf(connId, pktId uint16, fragTotal, fragId uint8, data []byte, addr netip.AddrPort) []byte {
	addrLen := 16
	if addr.Addr().Unmap().Is4() {
		addrLen = 4
	}
	// header: 2 + 2+2+1+1+2 = 10, plus addr: 1 + addrLen + 2
	buf := pool.GetBuffer(10 + 1 + addrLen + 2 + len(data))
	return writePacketBufInto(buf, connId, pktId, fragTotal, fragId, data, addr)
}

// writePacketBufInto serializes a full packet into the caller's buffer
// (which must be at least PacketOverHead+len(data)) and returns the used
// subslice. Conn-private scratch version of buildPacketBuf: the UDP send
// path reuses one buffer per association instead of a shared-pool round
// trip per datagram.
func writePacketBufInto(buf []byte, connId, pktId uint16, fragTotal, fragId uint8, data []byte, addr netip.AddrPort) []byte {
	var addrType byte
	var ip4 [4]byte
	var ip6 [16]byte
	var addrRaw []byte
	ip := addr.Addr().Unmap()
	if ip.Is4() {
		addrType = AtypIPv4
		ip4 = ip.As4()
		addrRaw = ip4[:]
	} else {
		addrType = AtypIPv6
		ip6 = ip.As16()
		addrRaw = ip6[:]
	}
	off := 0
	buf[off] = Ver5
	off++
	buf[off] = byte(PacketType)
	off++
	binary.BigEndian.PutUint16(buf[off:], connId)
	off += 2
	binary.BigEndian.PutUint16(buf[off:], pktId)
	off += 2
	buf[off] = fragTotal
	off++
	buf[off] = fragId
	off++
	binary.BigEndian.PutUint16(buf[off:], uint16(len(data)))
	off += 2
	buf[off] = addrType
	off++
	copy(buf[off:], addrRaw)
	off += len(addrRaw)
	binary.BigEndian.PutUint16(buf[off:], addr.Port())
	off += 2
	off += copy(buf[off:], data)
	// The returned slice must include the payload: sing-quic's decoder
	// rejects any datagram whose remaining bytes after the address differ
	// from the declared dataLength (io.ErrUnexpectedEOF), and the server
	// turns that into CloseWithError(0, "").
	return buf[:off]
}

// writePacketBufAddrNoneInto writes a tuic packet without address (ATYP_NONE)
// into dst (must have len >= 11 + len(data)) and returns the populated subslice.
func writePacketBufAddrNoneInto(buf []byte, connId, pktId uint16, fragTotal, fragId uint8, data []byte) []byte {
	off := 0
	buf[off] = Ver5
	off++
	buf[off] = byte(PacketType)
	off++
	binary.BigEndian.PutUint16(buf[off:], connId)
	off += 2
	binary.BigEndian.PutUint16(buf[off:], pktId)
	off += 2
	buf[off] = fragTotal
	off++
	buf[off] = fragId
	off++
	binary.BigEndian.PutUint16(buf[off:], uint16(len(data)))
	off += 2
	buf[off] = AtypNone
	off++
	off += copy(buf[off:], data)
	return buf[:off]
}

// buildPacketBufAddrNone builds a tuic packet without address (ATYP_NONE).
// Used for non-first fragments of a fragmented UDP packet.
func buildPacketBufAddrNone(connId, pktId uint16, fragTotal, fragId uint8, data []byte) []byte {
	// header: 2 + 2+2+1+1+2 = 10, plus AtypNone: 1
	buf := pool.GetBuffer(11 + len(data))
	return writePacketBufAddrNoneInto(buf, connId, pktId, fragTotal, fragId, data)
}

// fragWriteNative sends a large UDP packet via multiple QUIC datagrams.
func fragWriteNative(quicConn quic.Connection, connId, pktId uint16, addr netip.AddrPort, fullPayload []byte, fragSize int) error {
	return fragWriteNativeInto(quicConn, nil, connId, pktId, addr, fullPayload, fragSize)
}

// fragWriteNativeInto sends a large UDP packet via multiple QUIC datagrams,
// reusing caller-owned scratch when len(scratch) >= PacketOverHead + fragSize
// to avoid per-fragment global pool round-trips.
func fragWriteNativeInto(quicConn quic.Connection, scratch []byte, connId, pktId uint16, addr netip.AddrPort, fullPayload []byte, fragSize int) error {
	if fragSize <= 0 {
		return netproxy.DatagramDropped(&quic.DatagramTooLargeError{MaxDataLen: 0})
	}
	numFrags := (len(fullPayload) + fragSize - 1) / fragSize
	if numFrags > 255 {
		return netproxy.DatagramDropped(&quic.DatagramTooLargeError{MaxDataLen: int64(fragSize)})
	}
	ps, hasPrefixSender := quicConn.(datagramPrefixSender)
	useScratch := !hasPrefixSender && len(scratch) >= PacketOverHead+fragSize
	off := 0
	fragID := uint8(0)
	fragCount := uint8(numFrags)
	for off < len(fullPayload) {
		payloadSize := min(len(fullPayload)-off, fragSize)
		chunk := fullPayload[off : off+payloadSize]
		off += payloadSize

		var err error
		if hasPrefixSender {
			hdrBuf := scratch
			if len(hdrBuf) < 32 {
				var fallback [32]byte
				hdrBuf = fallback[:]
			}
			var hdr []byte
			if fragID == 0 {
				hdr = writePacketHeaderInto(hdrBuf[:32], connId, pktId, fragCount, fragID, uint16(len(chunk)), addr)
			} else {
				hdr = writePacketHeaderAddrNoneInto(hdrBuf[:32], connId, pktId, fragCount, fragID, uint16(len(chunk)))
			}
			err = ps.SendDatagramWithPrefix(hdr, chunk)
		} else {
			var buf []byte
			if useScratch {
				if fragID == 0 {
					buf = writePacketBufInto(scratch, connId, pktId, fragCount, fragID, chunk, addr)
				} else {
					buf = writePacketBufAddrNoneInto(scratch, connId, pktId, fragCount, fragID, chunk)
				}
			} else if fragID == 0 {
				// First fragment: includes full address.
				buf = buildPacketBuf(connId, pktId, fragCount, fragID, chunk, addr)
			} else {
				// Subsequent fragments: address type is NONE.
				buf = buildPacketBufAddrNone(connId, pktId, fragCount, fragID, chunk)
			}
			err = quicConn.SendDatagram(buf)
			if !useScratch {
				pool.PutBuffer(buf)
			}
		}
		if err != nil {
			return err
		}
		fragID++
	}
	return nil
}

// deFraggerInlineSize is the number of fragment slots stored inline.
// Most fragmented TUIC packets have 2-4 fragments; this avoids a heap allocation
// for the common case while falling back to a heap slice for larger FRAG_TOTAL.
const deFraggerInlineSize = 8

// deFraggerTimeout is how long an incomplete reassembly may retain its
// fragments before being abandoned. QUIC datagrams are unreliable, so a lost
// fragment can never arrive; without a timeout the deFragger (and the pooled
// buffers it holds) would leak until the association closes.
const deFraggerTimeout = 5 * time.Second

// deFraggerSweepInterval bounds how often ReadFromAddrPort scans for abandoned
// reassemblies, keeping the per-packet hot path cheap.
const deFraggerSweepInterval = deFraggerTimeout

var deFraggerPool = sync.Pool{
	New: func() any { return &deFragger{} },
}

// deFragger reassembles fragmented tuic UDP packets by PKT_ID.
type deFragger struct {
	pkgID uint16
	frags []*Packet
	count uint8
	// expiresAt is when an incomplete reassembly is abandoned (see
	// deFraggerTimeout). Set by the caller when the deFragger is created.
	expiresAt time.Time
	// inline stores fragment pointers for FRAG_TOTAL <= deFraggerInlineSize.
	// When frags is backed by inline, no heap allocation occurs for the slice.
	inline [deFraggerInlineSize]*Packet
}

// Feed feeds a fragment and returns the assembled result when complete.
// Feed always takes ownership of m and calls m.Release() on every return path
// (including single-fragment, duplicate, invalid, and short-buffer paths).
func (d *deFragger) Feed(m *Packet, p []byte) (n int, addrPort netip.AddrPort, assembled bool, err error) {
	if m.FRAG_TOTAL <= 1 {
		if len(m.DATA) > len(p) {
			m.Release()
			return 0, netip.AddrPort{}, true, netproxy.DatagramDropped(io.ErrShortBuffer)
		}
		ap, ok := tuicAddrToAddrPort(&m.ADDR)
		if !ok {
			m.Release()
			return 0, netip.AddrPort{}, true, netproxy.DatagramDropped(errors.New("tuic: invalid UDP source address"))
		}
		n = copy(p, m.DATA)
		m.Release()
		return n, ap, true, nil
	}
	if m.FRAG_ID >= m.FRAG_TOTAL {
		// Invalid fragment: release immediately.
		m.Release()
		return
	}
	if d.count == 0 {
		d.pkgID = m.PKT_ID
		if int(m.FRAG_TOTAL) <= deFraggerInlineSize {
			d.frags = d.inline[:m.FRAG_TOTAL]
		} else {
			d.frags = make([]*Packet, m.FRAG_TOTAL)
		}
		d.count = 1
		d.frags[m.FRAG_ID] = m
	} else if int(m.FRAG_TOTAL) != len(d.frags) || int(m.FRAG_ID) >= len(d.frags) {
		// A later fragment disagrees with the first one's FRAG_TOTAL (or would
		// index past the slice): drop it rather than leaking it or panicking.
		m.Release()
	} else if d.frags[m.FRAG_ID] != nil {
		// Duplicate fragment: the slot already holds this piece.
		m.Release()
	} else {
		d.frags[m.FRAG_ID] = m
		d.count++
		if int(d.count) == len(d.frags) {
			totalLen := 0
			for _, frag := range d.frags {
				totalLen += len(frag.DATA)
			}
			ap, addrOK := tuicAddrToAddrPort(&d.frags[0].ADDR)
			if totalLen > len(p) {
				d.releaseAll()
				return 0, netip.AddrPort{}, true, netproxy.DatagramDropped(io.ErrShortBuffer)
			}
			if !addrOK {
				d.releaseAll()
				return 0, netip.AddrPort{}, true, netproxy.DatagramDropped(errors.New("tuic: invalid UDP source address"))
			}
			for _, frag := range d.frags {
				n += copy(p[n:], frag.DATA)
			}
			// Release all assembled fragments back to pools.
			d.releaseAll()
			return n, ap, true, nil
		}
	}
	return
}

// releaseAll releases any stored fragments and resets the deFragger so it can
// be reused or returned to the pool. Called when an incomplete reassembly is
// abandoned (a fragment was lost and never arrived).
func (d *deFragger) releaseAll() {
	for _, frag := range d.frags {
		if frag != nil {
			frag.Release()
		}
	}
	d.frags = nil
	d.count = 0
	// Clear inline so a reused deFragger (FRAG_TOTAL <= inline size) does not
	// expose stale pointers before Feed overwrites each slot.
	for i := range d.inline {
		d.inline[i] = nil
	}
}

// getDeFragger returns a deFragger from the pool, ready for use.
func getDeFragger() *deFragger {
	return deFraggerPool.Get().(*deFragger)
}

// putDeFragger returns d to the pool after clearing inline references.
// This ensures the pool does not retain pointers to released Packet objects.
func putDeFragger(d *deFragger) {
	for i := range d.inline {
		d.inline[i] = nil
	}
	d.frags = nil
	deFraggerPool.Put(d)
}
