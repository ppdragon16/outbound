package masque

import (
	"errors"
	"fmt"
	"io"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/quic-go/quicvarint"
)

const (
	// capsuleTypeDatagram is the RFC 9297 DATAGRAM capsule type (0x00).
	capsuleTypeDatagram uint64 = 0
	// maxCapsuleLength bounds a single capsule payload read to prevent
	// unbounded allocations from malformed peers.
	maxCapsuleLength uint64 = 1 << 20
	// maxCapsuleBatchSize coalesces small outbound capsules into one write
	// matching outbound/pool's 64 KiB class.
	maxCapsuleBatchSize = 64 << 10
	// maxUDPPayloadSize is the maximum UDP datagram payload size.
	maxUDPPayloadSize = 65535
)

// readCapsuleVarint reads one QUIC variable-length integer from r using a
// stack-allocated buffer so idle CONNECT-UDP flows never retain a 4 KiB
// bufio.Reader.
func readCapsuleVarint(r io.Reader) (uint64, error) {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return 0, err
	}
	length := 1 << (first[0] >> 6)
	v := uint64(first[0] & 0x3f)
	if length == 1 {
		return v, nil
	}
	var rest [7]byte
	if _, err := io.ReadFull(r, rest[:length-1]); err != nil {
		if errors.Is(err, io.EOF) {
			return 0, io.ErrUnexpectedEOF
		}
		return 0, err
	}
	for i := 0; i < length-1; i++ {
		v = (v << 8) | uint64(rest[i])
	}
	return v, nil
}

// ReadDatagramCapsule reads the next RFC 9297 DATAGRAM capsule with RFC 9298
// context ID 0 from r. Unknown capsule types, non-zero context IDs, empty
// payloads, and payloads exceeding maxUDPPayloadSize are skipped cleanly.
//
// On a nil error, the caller owns rawBuf and must return it via
// pool.PutBuffer(rawBuf) after copying or consuming payload.
func ReadDatagramCapsule(r io.Reader) (rawBuf []byte, payload []byte, err error) {
	for {
		capsuleType, err := readCapsuleVarint(r)
		if err != nil {
			return nil, nil, err
		}
		capsuleLen, err := readCapsuleVarint(r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, nil, io.ErrUnexpectedEOF
			}
			return nil, nil, err
		}
		if capsuleLen > maxCapsuleLength {
			return nil, nil, fmt.Errorf("masque: capsule length %d exceeds limit %d", capsuleLen, maxCapsuleLength)
		}
		if capsuleType != capsuleTypeDatagram || capsuleLen == 0 || capsuleLen > uint64(maxUDPPayloadSize+8) {
			if capsuleLen > 0 {
				if _, err := io.CopyN(io.Discard, r, int64(capsuleLen)); err != nil {
					if errors.Is(err, io.EOF) {
						return nil, nil, io.ErrUnexpectedEOF
					}
					return nil, nil, err
				}
			}
			continue
		}
		buf := pool.GetBuffer(int(capsuleLen))
		raw := buf[:int(capsuleLen)]
		if _, err := io.ReadFull(r, raw); err != nil {
			pool.PutBuffer(buf)
			if errors.Is(err, io.EOF) {
				return nil, nil, io.ErrUnexpectedEOF
			}
			return nil, nil, err
		}
		contextID, consumed, err := quicvarint.Parse(raw)
		if err != nil {
			pool.PutBuffer(buf)
			return nil, nil, fmt.Errorf("masque: invalid capsule context id: %w", err)
		}
		if contextID != 0 || consumed >= len(raw) || len(raw)-consumed > maxUDPPayloadSize {
			pool.PutBuffer(buf)
			continue
		}
		return buf, raw[consumed:], nil
	}
}

// capsuleEncodedLen returns the wire length of a DATAGRAM capsule carrying a
// payload of payloadLen bytes with context ID 0.
func capsuleEncodedLen(payloadLen int) int {
	valueLen := 1 + payloadLen
	return 1 + quicvarint.Len(uint64(valueLen)) + valueLen
}

func appendDatagramCapsule(dst []byte, payload []byte) []byte {
	dst = append(dst, byte(capsuleTypeDatagram))
	dst = quicvarint.Append(dst, uint64(1+len(payload)))
	dst = append(dst, 0) // RFC 9298 context ID 0
	return append(dst, payload...)
}

// WriteDatagramCapsule encodes payload as an RFC 9297 DATAGRAM capsule with
// context ID 0 and writes it to w using a pooled buffer.
func WriteDatagramCapsule(w io.Writer, payload []byte) error {
	if len(payload) == 0 {
		return nil
	}
	if len(payload) > maxUDPPayloadSize {
		return fmt.Errorf("masque: capsule payload exceeds %d bytes: %w", maxUDPPayloadSize, io.ErrShortBuffer)
	}
	buf := pool.GetBuffer(capsuleEncodedLen(len(payload)))
	defer pool.PutBuffer(buf)
	out := appendDatagramCapsule(buf[:0], payload)
	_, err := iout.WriteFull(w, out)
	return err
}

// WriteDatagramCapsules encodes multiple UDP payloads as RFC 9297 DATAGRAM
// capsules (context ID 0) and writes them in coalesced pooled batches.
func WriteDatagramCapsules(w io.Writer, payloads [][]byte) error {
	if len(payloads) == 0 {
		return nil
	}
	for i := 0; i < len(payloads); {
		batchLen := 0
		j := i
		for j < len(payloads) {
			p := payloads[j]
			if len(p) == 0 {
				j++
				continue
			}
			if len(p) > maxUDPPayloadSize {
				return fmt.Errorf("masque: capsule payload exceeds %d bytes: %w", maxUDPPayloadSize, io.ErrShortBuffer)
			}
			n := capsuleEncodedLen(len(p))
			if batchLen > 0 && batchLen+n > maxCapsuleBatchSize {
				break
			}
			batchLen += n
			j++
		}
		if batchLen == 0 {
			i = j
			continue
		}
		buf := pool.GetBuffer(batchLen)
		out := buf[:0]
		for k := i; k < j; k++ {
			if len(payloads[k]) == 0 {
				continue
			}
			out = appendDatagramCapsule(out, payloads[k])
		}
		_, err := iout.WriteFull(w, out)
		pool.PutBuffer(buf)
		if err != nil {
			return err
		}
		i = j
	}
	return nil
}
