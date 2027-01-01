package snell

import (
	"crypto/cipher"
	cryptorand "crypto/rand"
	"errors"
	"io"
	"math"
	"math/bits"
	mathrand "math/rand/v2"
	"net"
	"time"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/pool"
)

const (
	v4FrameSize          = 1460
	v4FirstOverhead      = 55
	v4ResetOverhead      = 39
	v4InitialPaddingMin  = 0x100
	v4InitialPaddingSpan = 0x100
	v4MaxInitialPadding  = v4InitialPaddingMin + v4InitialPaddingSpan - 1
	v4IdleResetSec       = 31
)

type v4RecordReader struct {
	baseReader
	psk        []byte
	aead       cipher.AEAD
	nonce      [NonceLen]byte
	saltBuf    [SaltLen]byte
	hdrBuf     [HeaderCipherLen]byte
	padLen     int
	payloadLen int
}

func newV4RecordReader(conn net.Conn, psk []byte) *v4RecordReader {
	return &v4RecordReader{
		baseReader: baseReader{upstream: conn},
		psk:        psk,
	}
}

func (r *v4RecordReader) readRecord() ([]byte, error) {
	ar := r.ensureAR()
	if r.aead == nil {
		r.stage = readStageSalt
		if err := readFullResumable(ar, r.saltBuf[:], &r.pos, true); err != nil {
			return nil, err
		}
		aead, err := deriveAEAD(r.psk, r.saltBuf[:])
		if err != nil {
			r.stage = readStageIdle
			r.pos = 0
			return nil, err
		}
		r.aead = aead
		r.stage = readStageIdle
		r.pos = 0
	}
	if r.stage != readStageBody {
		r.stage = readStageHeader
		if err := readFullResumable(ar, r.hdrBuf[:], &r.pos, true); err != nil {
			return nil, err
		}
		hdr, err := r.aead.Open(r.hdrBuf[:0], r.nonce[:], r.hdrBuf[:], nil)
		incrementNonce(&r.nonce)
		r.stage = readStageIdle
		r.pos = 0
		if err != nil {
			return nil, err
		}
		paddingLen, payloadLen, err := parseRecordHeader(hdr, false)
		if err != nil {
			return nil, err
		}
		if payloadLen == 0 {
			if paddingLen != 0 {
				return nil, errUnexpectedPad
			}
			return nil, errZeroChunk
		}
		if payloadLen > V4MaxPayload || paddingLen > V4MaxPayload {
			return nil, errPayloadTooLarge
		}
		r.padLen = paddingLen
		r.payloadLen = payloadLen
		ensurePooledBuf(&r.buf, paddingLen+payloadLen+AEADTagLen)
		r.stage = readStageBody
		r.pos = 0
	}

	cipherLen := r.payloadLen + AEADTagLen
	frame := r.buf[:r.padLen+cipherLen]
	if err := readFullResumable(ar, frame, &r.pos, false); err != nil {
		return nil, err
	}
	r.stage = readStageIdle
	r.pos = 0
	padding := frame[:r.padLen]
	payloadCipher := frame[r.padLen:]
	if r.padLen > 0 {
		swapV4Padding(padding, payloadCipher)
	}
	payload, err := r.aead.Open(payloadCipher[:0], r.nonce[:], payloadCipher, nil)
	incrementNonce(&r.nonce)
	if err != nil {
		return nil, err
	}
	return payload, nil
}

type v4RecordWriter struct {
	upstream          io.Writer
	psk               []byte
	aead              cipher.AEAD
	nonce             [NonceLen]byte
	salt              [SaltLen]byte
	saltSent          bool
	initialPaddingLen uint16
	payloadLimit      int
	lastWriteUnix     int64
}

func newV4RecordWriter(conn net.Conn, psk []byte) *v4RecordWriter {
	return &v4RecordWriter{
		upstream: conn,
		psk:      psk,
	}
}

func (w *v4RecordWriter) initWriter() error {
	if w.aead != nil {
		return nil
	}
	if _, err := io.ReadFull(cryptorand.Reader, w.salt[:]); err != nil {
		return err
	}
	aead, err := deriveAEAD(w.psk, w.salt[:])
	if err != nil {
		return err
	}
	var padRand [1]byte
	if _, err := io.ReadFull(cryptorand.Reader, padRand[:]); err != nil {
		return err
	}
	w.aead = aead
	w.initialPaddingLen = uint16(v4InitialPaddingMin + int(padRand[0]))
	return nil
}

func nextV4PayloadLimit(saltSent bool, initialPaddingLen uint16, payloadLimit int, lastWriteUnix, nowUnix int64) (limit, nextLimit int) {
	if !saltSent {
		limit = v4FrameSize - v4FirstOverhead - int(initialPaddingLen)
	} else if lastWriteUnix != 0 && nowUnix-lastWriteUnix < v4IdleResetSec && payloadLimit > 0 {
		limit = payloadLimit
	} else {
		limit = v4FrameSize - v4ResetOverhead
	}
	nextLimit = min(limit+v4FrameSize-v4ResetOverhead, V4MaxPayload)
	return limit, nextLimit
}

func v4FrameLen(saltSent bool, payloadLen, paddingLen int) int {
	n := HeaderCipherLen + paddingLen
	if !saltSent {
		n += SaltLen
	}
	if payloadLen > 0 {
		n += payloadLen + AEADTagLen
	}
	return n
}

func (w *v4RecordWriter) nextPaddingLen(payloadLen int) int {
	if w.saltSent || payloadLen == 0 {
		return 0
	}
	return int(w.initialPaddingLen)
}

func (w *v4RecordWriter) encodeFrame(frame, payload []byte, paddingLen int) error {
	off := 0
	if !w.saltSent {
		copy(frame[off:], w.salt[:])
		w.saltSent = true
		off += SaltLen
	}
	hdr := frame[off : off+HeaderCipherLen]
	putRecordHeader(hdr, paddingLen, len(payload))
	w.aead.Seal(hdr[:0], w.nonce[:], hdr[:HeaderPlainLen], nil)
	incrementNonce(&w.nonce)
	off += HeaderCipherLen

	padding := frame[off : off+paddingLen]
	off += paddingLen

	if len(payload) > 0 {
		region := frame[off : off+len(payload)+AEADTagLen]
		w.aead.Seal(region[:0], w.nonce[:], payload, nil)
		incrementNonce(&w.nonce)
		if paddingLen > 0 {
			if err := fillV4Padding(padding, region); err != nil {
				return err
			}
			swapV4Padding(padding, region)
		}
	}
	return nil
}

func (w *v4RecordWriter) writeFrame(payload []byte, paddingLen int) error {
	if len(payload) > V4MaxPayload || paddingLen > V4MaxPayload {
		return errPayloadTooLarge
	}
	if len(payload) == 0 && paddingLen != 0 {
		return errUnexpectedPad
	}
	totalLen := v4FrameLen(w.saltSent, len(payload), paddingLen)
	raw := pool.GetBuffer(totalLen)
	defer pool.PutBuffer(raw)
	frame := raw[:totalLen]
	if err := w.encodeFrame(frame, payload, paddingLen); err != nil {
		return err
	}
	_, err := iout.WriteFull(w.upstream, frame)
	return err
}

func (w *v4RecordWriter) writeStream(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	if err := w.initWriter(); err != nil {
		return err
	}
	type v4Plan struct {
		payloadLen int
		paddingLen int
		totalLen   int
	}
	nowUnix := time.Now().Unix()
	var stackPlans [16]v4Plan
	for len(p) > 0 {
		plans := stackPlans[:0]
		total := 0
		simSaltSent := w.saltSent
		simLimit := w.payloadLimit
		simLast := w.lastWriteUnix
		rem := p
		for len(rem) > 0 {
			limit, nextLimit := nextV4PayloadLimit(simSaltSent, w.initialPaddingLen, simLimit, simLast, nowUnix)
			n := min(len(rem), limit)
			padLen := 0
			if !simSaltSent && n > 0 {
				padLen = int(w.initialPaddingLen)
			}
			frameLen := v4FrameLen(simSaltSent, n, padLen)
			if len(plans) > 0 && (total+frameLen > streamFlushThreshold || len(plans) == len(stackPlans)) {
				break
			}
			plans = append(plans, v4Plan{payloadLen: n, paddingLen: padLen, totalLen: frameLen})
			total += frameLen
			simSaltSent = true
			simLimit = nextLimit
			simLast = nowUnix
			rem = rem[n:]
		}
		raw := pool.GetBuffer(total)
		out := raw[:total]
		off := 0
		for _, pl := range plans {
			if err := w.encodeFrame(out[off:off+pl.totalLen], p[:pl.payloadLen], pl.paddingLen); err != nil {
				pool.PutBuffer(raw)
				return err
			}
			off += pl.totalLen
			p = p[pl.payloadLen:]
		}
		w.payloadLimit = simLimit
		w.lastWriteUnix = simLast
		_, err := iout.WriteFull(w.upstream, out)
		pool.PutBuffer(raw)
		if err != nil {
			return err
		}
	}
	return nil
}

func (w *v4RecordWriter) writePacket(p []byte) error {
	if len(p) > V4MaxPayload {
		return errPayloadTooLarge
	}
	if err := w.initWriter(); err != nil {
		return err
	}
	return w.writeFrame(p, w.nextPaddingLen(len(p)))
}

func (w *v4RecordWriter) writeZeroChunkLocked() error {
	nowUnix := time.Now().Unix()
	_, nextLimit := nextV4PayloadLimit(w.saltSent, w.initialPaddingLen, w.payloadLimit, w.lastWriteUnix, nowUnix)
	w.payloadLimit = nextLimit
	w.lastWriteUnix = nowUnix
	return w.writeFrame(nil, 0)
}

func (w *v4RecordWriter) writeZeroChunk() error {
	if err := w.initWriter(); err != nil {
		return err
	}
	return w.writeZeroChunkLocked()
}

func (w *v4RecordWriter) maxPacketPayload() int { return V4MaxPayload }

func swapV4Padding(padding, payloadCipher []byte) {
	limit := min(len(padding), len(payloadCipher))
	for i := 0; i < limit; i += 2 {
		padding[i], payloadCipher[i] = payloadCipher[i], padding[i]
	}
}

func fillV4Padding(padding, payloadCipher []byte) error {
	if len(padding) == 0 {
		return nil
	}
	// Match Surge 6.7.0 / mihomo / sing-snell: count ones over complete 32-bit
	// chunks, compute zeros against the full ciphertext length.
	payloadOnes := 0
	for _, b := range payloadCipher[:len(payloadCipher)&^3] {
		payloadOnes += bits.OnesCount8(b)
	}
	payloadZeros := 8*len(payloadCipher) - payloadOnes
	if payloadZeros <= 0 {
		_, err := io.ReadFull(cryptorand.Reader, padding)
		return err
	}

	ratio := float64(payloadOnes) / float64(payloadZeros)
	if ratio <= 0.5 || ratio >= 1.6 {
		_, err := io.ReadFull(cryptorand.Reader, padding)
		return err
	}

	var seed [32]byte
	if _, err := io.ReadFull(cryptorand.Reader, seed[:]); err != nil {
		return err
	}
	rng := mathrand.NewChaCha8(seed)

	targetRatioBase := 1.6
	if payloadZeros < payloadOnes {
		targetRatioBase = 0.4
	}
	jitter := float64(rng.Uint64()>>11) / math.Exp2(53)
	targetRatio := targetRatioBase + jitter/10
	totalBits := 8 * (len(padding) + len(payloadCipher))
	targetOnes := int(float64(totalBits)*(targetRatio/(targetRatio+1)) - float64(payloadOnes))
	if targetOnes < 0 || targetOnes > 8*len(padding) {
		_, err := io.ReadFull(cryptorand.Reader, padding)
		return err
	}
	return fillV4BitCountPadding(padding, targetOnes, rng)
}

func fillV4BitCountPadding(padding []byte, oneBits int, rng *mathrand.ChaCha8) error {
	padBits := 8 * len(padding)
	if oneBits < 0 || oneBits > padBits {
		return errors.New("snell: invalid v4 padding bit count")
	}
	var stackBits [v4MaxInitialPadding * 8]byte
	var bitset []byte
	if padBits <= len(stackBits) {
		bitset = stackBits[:padBits]
	} else {
		bitset = make([]byte, padBits)
	}
	for i := range oneBits {
		bitset[i] = 1
	}
	for i := padBits - 1; i > 0; i-- {
		j := int(rng.Uint64() % uint64(i+1))
		bitset[i], bitset[j] = bitset[j], bitset[i]
	}
	clear(padding)
	for i, bit := range bitset {
		if bit == 1 {
			padding[i/8] |= 1 << uint(i%8)
		}
	}
	return nil
}
