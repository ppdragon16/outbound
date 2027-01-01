package snell

import (
	"crypto/cipher"
	cryptorand "crypto/rand"
	"io"
	"net"
	"time"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/pool"
)

// --- unsafe-raw ---

type v6RawReader struct {
	baseReader
	hdrBuf [HeaderPlainLen]byte
}

func newV6RawReader(conn net.Conn) *v6RawReader {
	return &v6RawReader{baseReader: baseReader{upstream: conn}}
}

func (r *v6RawReader) readRecord() ([]byte, error) {
	ar := r.ensureAR()
	if _, err := io.ReadFull(ar, r.hdrBuf[:]); err != nil {
		return nil, err
	}
	paddingLen, payloadLen, err := parseRecordHeader(r.hdrBuf[:], true)
	if err != nil {
		return nil, err
	}
	if paddingLen != 0 {
		return nil, errUnexpectedPad
	}
	if payloadLen == 0 {
		return nil, errZeroChunk
	}
	payload := ensurePooledBuf(&r.buf, payloadLen)
	if _, err := io.ReadFull(ar, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

type v6RawWriter struct {
	upstream io.Writer
}

func (w *v6RawWriter) writeRecord(payload []byte) error {
	if len(payload) > V6MaxPayload {
		return errPayloadTooLarge
	}
	totalLen := HeaderPlainLen + len(payload)
	raw := pool.GetBuffer(totalLen)
	defer pool.PutBuffer(raw)
	rec := raw[:totalLen]
	putRecordHeader(rec, 0, len(payload))
	copy(rec[HeaderPlainLen:], payload)
	_, err := iout.WriteFull(w.upstream, rec)
	return err
}

func (w *v6RawWriter) writeStream(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	for len(p) > 0 {
		n := min(len(p), V6MaxPayload)
		if err := w.writeRecord(p[:n]); err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}

func (w *v6RawWriter) writePacket(p []byte) error { return w.writeRecord(p) }
func (w *v6RawWriter) writeZeroChunk() error      { return w.writeRecord(nil) }
func (w *v6RawWriter) maxPacketPayload() int      { return V6MaxPayload }

// --- unshaped ---

type v6UnshapedReader struct {
	baseReader
	psk    []byte
	aead   cipher.AEAD
	nonce  [NonceLen]byte
	hdrBuf [HeaderCipherLen]byte
}

func newV6UnshapedReader(conn net.Conn, psk []byte) *v6UnshapedReader {
	return &v6UnshapedReader{
		baseReader: baseReader{upstream: conn},
		psk:        psk,
	}
}

func (r *v6UnshapedReader) readRecord() ([]byte, error) {
	ar := r.ensureAR()
	if r.aead == nil {
		aead, err := r.initSaltAEAD(ar, r.psk)
		if err != nil {
			return nil, err
		}
		r.aead = aead
	}
	if _, err := io.ReadFull(ar, r.hdrBuf[:]); err != nil {
		return nil, err
	}
	hdr, err := r.aead.Open(r.hdrBuf[:0], r.nonce[:], r.hdrBuf[:], nil)
	incrementNonce(&r.nonce)
	if err != nil {
		return nil, err
	}
	paddingLen, payloadLen, err := parseRecordHeader(hdr, true)
	if err != nil {
		return nil, err
	}
	if paddingLen != 0 {
		return nil, errUnexpectedPad
	}
	if payloadLen == 0 {
		return nil, errZeroChunk
	}
	body := ensurePooledBuf(&r.buf, payloadLen+AEADTagLen)
	if _, err := io.ReadFull(ar, body); err != nil {
		return nil, err
	}
	payload, err := r.aead.Open(body[:0], r.nonce[:], body, nil)
	incrementNonce(&r.nonce)
	if err != nil {
		return nil, err
	}
	return payload, nil
}

type v6UnshapedWriter struct {
	upstream io.Writer
	psk      []byte
	aead     cipher.AEAD
	nonce    [NonceLen]byte
	salt     [SaltLen]byte
	saltSent bool
}

func newV6UnshapedWriter(conn net.Conn, psk []byte) *v6UnshapedWriter {
	return &v6UnshapedWriter{
		upstream: conn,
		psk:      psk,
	}
}

func (w *v6UnshapedWriter) initWriter() error {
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
	w.aead = aead
	return nil
}

func (w *v6UnshapedWriter) recordSize(payloadLen int) int {
	n := HeaderCipherLen
	if !w.saltSent {
		n += SaltLen
	}
	if payloadLen > 0 {
		n += payloadLen + AEADTagLen
	}
	return n
}

func (w *v6UnshapedWriter) encodeRecord(dst, payload []byte) {
	off := 0
	if !w.saltSent {
		copy(dst[off:], w.salt[:])
		w.saltSent = true
		off += SaltLen
	}
	hdr := dst[off : off+HeaderCipherLen]
	putRecordHeader(hdr, 0, len(payload))
	w.aead.Seal(hdr[:0], w.nonce[:], hdr[:HeaderPlainLen], nil)
	incrementNonce(&w.nonce)
	off += HeaderCipherLen
	if len(payload) > 0 {
		region := dst[off : off+len(payload)+AEADTagLen]
		w.aead.Seal(region[:0], w.nonce[:], payload, nil)
		incrementNonce(&w.nonce)
	}
}

func (w *v6UnshapedWriter) writeOne(payload []byte) error {
	if len(payload) > V6MaxPayload {
		return errPayloadTooLarge
	}
	if err := w.initWriter(); err != nil {
		return err
	}
	totalLen := w.recordSize(len(payload))
	raw := pool.GetBuffer(totalLen)
	defer pool.PutBuffer(raw)
	out := raw[:totalLen]
	w.encodeRecord(out, payload)
	_, err := iout.WriteFull(w.upstream, out)
	return err
}

func (w *v6UnshapedWriter) writeStream(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	if err := w.initWriter(); err != nil {
		return err
	}
	for len(p) > 0 {
		total := 0
		if !w.saltSent {
			total += SaltLen
		}
		batchBytes := 0
		rem := p
		for len(rem) > 0 {
			n := min(len(rem), V6MaxPayload)
			recLen := HeaderCipherLen + n + AEADTagLen
			if batchBytes > 0 && total+recLen > streamFlushThreshold {
				break
			}
			total += recLen
			batchBytes += n
			rem = rem[n:]
		}
		raw := pool.GetBuffer(total)
		out := raw[:total]
		off := 0
		chunk := p[:batchBytes]
		for len(chunk) > 0 {
			n := min(len(chunk), V6MaxPayload)
			sz := w.recordSize(n)
			w.encodeRecord(out[off:off+sz], chunk[:n])
			off += sz
			chunk = chunk[n:]
		}
		_, err := iout.WriteFull(w.upstream, out)
		pool.PutBuffer(raw)
		if err != nil {
			return err
		}
		p = p[batchBytes:]
	}
	return nil
}

func (w *v6UnshapedWriter) writePacket(p []byte) error { return w.writeOne(p) }
func (w *v6UnshapedWriter) writeZeroChunk() error      { return w.writeOne(nil) }
func (w *v6UnshapedWriter) maxPacketPayload() int      { return V6MaxPayload }

// --- default (shaped) ---

type v6ShapedReader struct {
	baseReader
	psk     []byte
	profile *v6Profile
	aead    cipher.AEAD
	nonce   [NonceLen]byte
	seq     uint32
	headBuf [v6MaxSaltBlockLen + HeaderCipherLen]byte // reused for saltBlock (<=144B) and prefix+hdr (<=151B)
}

func newV6ShapedReader(conn net.Conn, psk []byte, profile *v6Profile) *v6ShapedReader {
	return &v6ShapedReader{
		baseReader: baseReader{upstream: conn},
		psk:        psk,
		profile:    profile,
	}
}

func (r *v6ShapedReader) readRecord() ([]byte, error) {
	ar := r.ensureAR()
	if r.aead == nil {
		block := r.headBuf[:r.profile.saltBlockLen]
		if _, err := io.ReadFull(ar, block); err != nil {
			return nil, err
		}
		salt := r.profile.extractSalt(block)
		aead, err := deriveAEAD(r.psk, salt[:])
		if err != nil {
			return nil, err
		}
		r.aead = aead
	}
	prefixLen := r.profile.recordPrefixLen(r.seq)
	head := r.headBuf[:prefixLen+HeaderCipherLen]
	if _, err := io.ReadFull(ar, head); err != nil {
		return nil, err
	}
	prefix := head[:prefixLen]
	hdrCipher := head[prefixLen:]
	hdr, err := r.aead.Open(hdrCipher[:0], r.nonce[:], hdrCipher, prefix)
	incrementNonce(&r.nonce)
	if err != nil {
		return nil, err
	}
	// Official snell-server v6 ignores the two reserved bytes in default mode.
	paddingLen, payloadLen, err := parseRecordHeader(hdr, false)
	if err != nil {
		return nil, err
	}
	seq := r.seq
	r.seq++

	if payloadLen == 0 {
		var discard [512]byte
		for rem := paddingLen; rem > 0; {
			n := min(rem, len(discard))
			if _, err := io.ReadFull(ar, discard[:n]); err != nil {
				return nil, err
			}
			rem -= n
		}
		return nil, errZeroChunk
	}
	body := ensurePooledBuf(&r.buf, paddingLen+payloadLen+AEADTagLen)
	if _, err := io.ReadFull(ar, body); err != nil {
		return nil, err
	}
	padding := body[:paddingLen]
	payloadCipher := body[paddingLen:]
	r.profile.mixPaddingPayload(seq, padding, payloadCipher)
	payload, err := r.aead.Open(payloadCipher[:0], r.nonce[:], payloadCipher, padding)
	incrementNonce(&r.nonce)
	if err != nil {
		return nil, err
	}
	return payload, nil
}

type v6ShapedWriter struct {
	upstream      io.Writer
	psk           []byte
	profile       *v6Profile
	aead          cipher.AEAD
	nonce         [NonceLen]byte
	salt          [SaltLen]byte
	saltSent      bool
	seq           uint32
	chunkSize     int
	lastWriteUnix int64
}

func newV6ShapedWriter(conn net.Conn, psk []byte, profile *v6Profile) *v6ShapedWriter {
	return &v6ShapedWriter{
		upstream: conn,
		psk:      psk,
		profile:  profile,
	}
}

func (w *v6ShapedWriter) initWriter() error {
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
	w.aead = aead
	return nil
}

func nextV6PayloadLimit(p *v6Profile, seq uint32, chunkSize int, lastWriteUnix, nowUnix int64) (limit, nextChunk int) {
	if lastWriteUnix == 0 || nowUnix-lastWriteUnix > int64(p.idleResetSec) {
		chunkSize = p.chunkInitial
	}
	if chunkSize == 0 {
		chunkSize = p.chunkInitial
	}
	limit = p.chunkPayloadLimit(seq, chunkSize)
	if seq == 0 {
		limit = min(limit, p.firstRecordCap)
	}
	return max(1, min(limit, V6MaxPayload)), p.nextChunkSize(chunkSize)
}

func (w *v6ShapedWriter) payloadLimitFor(nowUnix int64) int {
	limit, nextChunk := nextV6PayloadLimit(w.profile, w.seq, w.chunkSize, w.lastWriteUnix, nowUnix)
	w.chunkSize = nextChunk
	w.lastWriteUnix = nowUnix
	return limit
}

func (w *v6ShapedWriter) planRecord(seq uint32, saltSent bool, payloadLen int) (saltBlockLen, prefixLen, paddingLen, payloadCipherLen int) {
	prefixLen = w.profile.recordPrefixLen(seq)
	saltPrefixLen := 0
	if !saltSent {
		saltBlockLen = w.profile.saltBlockLen
		saltPrefixLen = saltBlockLen - SaltLen
	}
	paddingLen = w.profile.paddingLen(seq, payloadLen, prefixLen, saltPrefixLen, saltBlockLen)
	if payloadLen > 0 {
		payloadCipherLen = payloadLen + AEADTagLen
	}
	return saltBlockLen, prefixLen, paddingLen, payloadCipherLen
}

func (w *v6ShapedWriter) encodePlannedRecord(rec, payload []byte, saltBlockLen, prefixLen, paddingLen, payloadCipherLen int) {
	off := 0
	if saltBlockLen > 0 {
		block := rec[:saltBlockLen]
		w.profile.fillPadding(0xffffffff, block)
		w.profile.writeSaltBlock(w.salt[:], block)
		w.saltSent = true
		off += saltBlockLen
	}
	prefix := rec[off : off+prefixLen]
	w.profile.fillPadding(w.seq, prefix)
	off += prefixLen

	hdr := rec[off : off+HeaderCipherLen]
	putRecordHeader(hdr, paddingLen, len(payload))
	w.aead.Seal(hdr[:0], w.nonce[:], hdr[:HeaderPlainLen], prefix)
	incrementNonce(&w.nonce)
	off += HeaderCipherLen

	padding := rec[off : off+paddingLen]
	w.profile.fillPadding(w.seq, padding)
	off += paddingLen

	if len(payload) > 0 {
		region := rec[off : off+payloadCipherLen]
		w.aead.Seal(region[:0], w.nonce[:], payload, padding)
		incrementNonce(&w.nonce)
		w.profile.mixPaddingPayload(w.seq, padding, region)
	}
	w.seq++
}

func (w *v6ShapedWriter) writeSingle(payload []byte) error {
	if len(payload) > V6MaxPayload {
		return errPayloadTooLarge
	}
	if err := w.initWriter(); err != nil {
		return err
	}
	w.payloadLimitFor(time.Now().Unix())
	sb, px, pd, pc := w.planRecord(w.seq, w.saltSent, len(payload))
	totalLen := sb + px + HeaderCipherLen + pd + pc
	raw := pool.GetBuffer(totalLen)
	defer pool.PutBuffer(raw)
	rec := raw[:totalLen]
	w.encodePlannedRecord(rec, payload, sb, px, pd, pc)
	_, err := iout.WriteFull(w.upstream, rec)
	return err
}

func (w *v6ShapedWriter) writeStream(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	if err := w.initWriter(); err != nil {
		return err
	}
	nowUnix := time.Now().Unix()
	type planned struct {
		payloadLen, sb, px, pd, pc int
	}
	var stackPlans [16]planned
	for len(p) > 0 {
		plans := stackPlans[:0]
		total := 0
		simSeq := w.seq
		simSaltSent := w.saltSent
		simChunk := w.chunkSize
		simLast := w.lastWriteUnix
		rem := p
		for len(rem) > 0 {
			limit, nextChunk := nextV6PayloadLimit(w.profile, simSeq, simChunk, simLast, nowUnix)
			n := min(len(rem), limit)
			sb, px, pd, pc := w.planRecord(simSeq, simSaltSent, n)
			recLen := sb + px + HeaderCipherLen + pd + pc
			if len(plans) > 0 && (total+recLen > streamFlushThreshold || len(plans) == len(stackPlans)) {
				break
			}
			plans = append(plans, planned{payloadLen: n, sb: sb, px: px, pd: pd, pc: pc})
			total += recLen
			simSaltSent = true
			simSeq++
			simChunk = nextChunk
			simLast = nowUnix
			rem = rem[n:]
		}
		raw := pool.GetBuffer(total)
		out := raw[:total]
		off := 0
		for _, pl := range plans {
			recLen := pl.sb + pl.px + HeaderCipherLen + pl.pd + pl.pc
			w.encodePlannedRecord(out[off:off+recLen], p[:pl.payloadLen], pl.sb, pl.px, pl.pd, pl.pc)
			off += recLen
			p = p[pl.payloadLen:]
		}
		w.chunkSize = simChunk
		w.lastWriteUnix = simLast
		_, err := iout.WriteFull(w.upstream, out)
		pool.PutBuffer(raw)
		if err != nil {
			return err
		}
	}
	return nil
}

func (w *v6ShapedWriter) writePacket(p []byte) error { return w.writeSingle(p) }
func (w *v6ShapedWriter) writeZeroChunk() error      { return w.writeSingle(nil) }
func (w *v6ShapedWriter) maxPacketPayload() int      { return V6MaxPayload }
