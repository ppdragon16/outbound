package ws

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/pool"
)

const (
	opContinuation byte = 0x0
	opText         byte = 0x1
	opBinary       byte = 0x2
	opClose        byte = 0x8
	opPing         byte = 0x9
	opPong         byte = 0xA

	finBit  byte = 0x80
	rsvMask byte = 0x70
	opMask  byte = 0x0F
	maskBit byte = 0x80
	lenMask byte = 0x7F

	// readBufSize is the pooled scratch buffer size rented on demand while
	// parsing frame headers or coalescing small reads. Idle connections retain
	// no buffer at all: rbuf is returned to outbound/pool as soon as drained.
	readBufSize = 4096

	// maxWriteFramePayload caps each outgoing frame so header + payload fits
	// inside outbound/pool's 64 KiB class (65536B). Larger Write calls are
	// split into independent binary frames reusing one 64 KiB buffer.
	maxWriteFramePayload = 65536 - 14

	// ctrlWriteTimeout bounds control-frame replies (Pong/Close) sent from Read.
	ctrlWriteTimeout = 250 * time.Millisecond
)

var (
	errProtocol      = errors.New("websocket: protocol error")
	errMaskedServer  = errors.New("websocket: unexpected masked server frame")
	errReservedBits  = errors.New("websocket: non-zero reserved bits")
	errBadControl    = errors.New("websocket: invalid control frame")
	errBadFragment   = errors.New("websocket: invalid frame fragmentation")
	errInvalidLength = errors.New("websocket: invalid payload length")
)

// conn implements net.Conn over an RFC 6455 WebSocket client connection.
// All frame read/write scratch buffers are rented from outbound/pool on demand
// and returned immediately when drained/flushed, so idle connections retain
// zero buffer memory.
type conn struct {
	raw net.Conn

	readMu        sync.Mutex
	rbuf          []byte // pooled read scratch; nil whenever rpos == rend
	rpos          int
	rend          int
	readErr       error // deferred error observed alongside n > 0 bytes
	remaining     int64 // unread bytes left in current data frame
	inMessage     bool  // true while inside a multi-frame fragmented data message
	closeReceived bool  // true after peer Close frame received

	writeMu   sync.Mutex
	writeErr  error // sticky error after a partial frame write (wn > 0)
	writeDLMu sync.Mutex

	userReadDL  atomic.Int64
	userWriteDL atomic.Int64

	pongMu         sync.Mutex
	hasPendingPong atomic.Bool
	pendingPong    [125]byte
	pendingPongLen int

	closed    atomic.Bool
	closeOnce sync.Once
	closeSent atomic.Bool
}

func newConn(raw net.Conn, rbuf []byte, rpos, rend int) *conn {
	c := &conn{raw: raw}
	if rbuf != nil && rpos < rend {
		c.rbuf = rbuf
		c.rpos = rpos
		c.rend = rend
	} else if rbuf != nil {
		pool.PutBuffer(rbuf)
	}
	return c
}

func (c *conn) releaseReadBufLocked() {
	if c.rbuf != nil {
		pool.PutBuffer(c.rbuf)
		c.rbuf = nil
		c.rpos = 0
		c.rend = 0
	}
}

// ensureBufferedLocked ensures at least need unread bytes are available in
// c.rbuf without consuming them, so a read timeout mid-header or mid-control
// leaves framing state intact for the next Read call.
// Caller must hold c.readMu and ensure need <= readBufSize.
func (c *conn) ensureBufferedLocked(need int) error {
	for c.rend-c.rpos < need {
		if c.readErr != nil {
			err := c.readErr
			c.readErr = nil
			return err
		}
		if c.rbuf == nil {
			c.rbuf = pool.GetBuffer(readBufSize)
			c.rpos = 0
			c.rend = 0
		} else if c.rpos > 0 && len(c.rbuf)-c.rpos < need {
			n := copy(c.rbuf, c.rbuf[c.rpos:c.rend])
			c.rpos = 0
			c.rend = n
		}
		rn, err := c.raw.Read(c.rbuf[c.rend:])
		if rn > 0 {
			c.rend += rn
			if err != nil {
				c.readErr = err
			}
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (c *conn) consumeBufferedLocked(n int) {
	c.rpos += n
	if c.rpos == c.rend {
		c.releaseReadBufLocked()
	}
}

func isResumableReadErr(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func isValidCloseCode(code uint16) bool {
	return (code >= 1000 && code <= 1003) ||
		(code >= 1007 && code <= 1014) ||
		(code >= 3000 && code <= 4999)
}

// nextDataFrameLocked advances past any control frames (Ping/Pong/Close) until
// a non-empty data frame header has been parsed into c.remaining.
// Caller must hold c.readMu.
func (c *conn) nextDataFrameLocked() error {
	for {
		if err := c.ensureBufferedLocked(2); err != nil {
			if errors.Is(err, io.EOF) && (c.inMessage || c.rend > c.rpos) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		b0, b1 := c.rbuf[c.rpos], c.rbuf[c.rpos+1]
		if b0&rsvMask != 0 {
			return errReservedBits
		}
		if b1&maskBit != 0 {
			return errMaskedServer
		}
		fin := b0&finBit != 0
		opcode := b0 & opMask
		lenCode := b1 & lenMask

		// RFC 6455 §5.5: control frames must be unfragmented and <= 125 bytes
		// (extended 126/127 encodings are forbidden on control frames).
		isControl := opcode&0x08 != 0
		if isControl && (!fin || lenCode > 125) {
			return errBadControl
		}

		hdrLen := 2
		plen := int64(lenCode)
		switch lenCode {
		case 126:
			hdrLen = 4
			if err := c.ensureBufferedLocked(hdrLen); err != nil {
				if errors.Is(err, io.EOF) {
					return io.ErrUnexpectedEOF
				}
				return err
			}
			plen = int64(binary.BigEndian.Uint16(c.rbuf[c.rpos+2 : c.rpos+4]))
			if plen < 126 {
				return errInvalidLength
			}
		case 127:
			hdrLen = 10
			if err := c.ensureBufferedLocked(hdrLen); err != nil {
				if errors.Is(err, io.EOF) {
					return io.ErrUnexpectedEOF
				}
				return err
			}
			rawLen := binary.BigEndian.Uint64(c.rbuf[c.rpos+2 : c.rpos+10])
			if rawLen&(1<<63) != 0 || rawLen < 65536 {
				return errInvalidLength
			}
			plen = int64(rawLen)
		}

		if isControl {
			total := hdrLen + int(plen)
			if err := c.ensureBufferedLocked(total); err != nil {
				if errors.Is(err, io.EOF) {
					return io.ErrUnexpectedEOF
				}
				return err
			}
			var ctrl [125]byte
			if plen > 0 {
				copy(ctrl[:plen], c.rbuf[c.rpos+hdrLen:c.rpos+total])
			}
			c.consumeBufferedLocked(total)

			switch opcode {
			case opPing:
				// RFC 6455 §5.5.3: reply to Ping without blocking Read indefinitely.
				c.replyPongFromRead(ctrl[:plen])
			case opPong:
				// Unsolicited or solicited Pong: ignore.
			case opClose:
				if plen == 1 {
					return errBadControl
				}
				c.closeReceived = true
				if c.closeSent.CompareAndSwap(false, true) {
					var closeBody []byte
					if plen >= 2 && isValidCloseCode(binary.BigEndian.Uint16(ctrl[:2])) {
						closeBody = ctrl[:2]
					}
					c.tryWriteControlBounded(opClose, closeBody)
				}
				c.releaseReadBufLocked()
				return io.EOF
			default:
				return fmt.Errorf("%w: unknown control opcode %d", errProtocol, opcode)
			}
			continue
		}

		c.consumeBufferedLocked(hdrLen)

		switch opcode {
		case opBinary, opText:
			if c.inMessage {
				return errBadFragment
			}
			c.inMessage = !fin
		case opContinuation:
			if !c.inMessage {
				return errBadFragment
			}
			c.inMessage = !fin
		default:
			return fmt.Errorf("%w: unknown data opcode %d", errProtocol, opcode)
		}

		if plen == 0 {
			continue
		}
		c.remaining = plen
		return nil
	}
}

func (c *conn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.closed.Load() {
		c.releaseReadBufLocked()
		return 0, net.ErrClosed
	}
	if c.closeReceived {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}

	if c.remaining == 0 {
		if err := c.nextDataFrameLocked(); err != nil {
			if c.closed.Load() {
				c.releaseReadBufLocked()
				return 0, net.ErrClosed
			}
			if !isResumableReadErr(err) {
				c.releaseReadBufLocked()
			}
			return 0, err
		}
	}

	want := len(p)
	if int64(want) > c.remaining {
		want = int(c.remaining)
	}

	// Serve any already-buffered bytes first, returning the pooled buffer the
	// moment it is drained.
	if c.rpos < c.rend {
		n := copy(p[:want], c.rbuf[c.rpos:c.rend])
		c.remaining -= int64(n)
		c.consumeBufferedLocked(n)
		return n, nil
	}

	if c.readErr != nil {
		err := c.readErr
		c.readErr = nil
		if c.closed.Load() {
			return 0, net.ErrClosed
		}
		if errors.Is(err, io.EOF) && (c.remaining > 0 || c.inMessage) {
			return 0, io.ErrUnexpectedEOF
		}
		return 0, err
	}

	// Zero-copy fast path: read remaining frame body directly into caller's p.
	n, err := c.raw.Read(p[:want])
	c.remaining -= int64(n)
	if n > 0 && err != nil {
		c.readErr = err
		return n, nil
	}
	if err != nil {
		if c.closed.Load() {
			return n, net.ErrClosed
		}
		if errors.Is(err, io.EOF) && (c.remaining > 0 || c.inMessage) {
			return n, io.ErrUnexpectedEOF
		}
	}
	return n, err
}

func (c *conn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.writeBinaryLocked(b)
}

// writeBinaryLocked writes b as one or more independent binary WebSocket frames
// (each <= maxWriteFramePayload so header + payload fits in a 64 KiB pooled buffer).
// Caller must hold c.writeMu.
func (c *conn) writeBinaryLocked(b []byte) (int, error) {
	if c.closed.Load() || c.closeSent.Load() {
		return 0, net.ErrClosed
	}
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if len(b) == 0 {
		return 0, nil
	}

	if len(b) <= maxWriteFramePayload {
		hdrLen := frameHeaderLen(len(b))
		buf := pool.GetBuffer(hdrLen + len(b))
		n := encodeClientFrame(buf, true, opBinary, b)
		wn, err := iout.WriteFull(c.raw, buf[:n])
		pool.PutBuffer(buf)
		if err != nil {
			if wn > 0 {
				c.writeErr = err
			}
			if c.closed.Load() {
				return 0, net.ErrClosed
			}
			return 0, err
		}
		c.flushPendingPongLocked()
		return len(b), nil
	}

	buf := pool.GetBuffer(65536)
	defer pool.PutBuffer(buf)

	written := 0
	for written < len(b) {
		end := min(written+maxWriteFramePayload, len(b))
		chunk := b[written:end]
		n := encodeClientFrame(buf, true, opBinary, chunk)
		wn, err := iout.WriteFull(c.raw, buf[:n])
		if err != nil {
			if wn > 0 {
				c.writeErr = err
			}
			if c.closed.Load() {
				return written, net.ErrClosed
			}
			return written, err
		}
		written = end
	}
	c.flushPendingPongLocked()
	return written, nil
}

func (c *conn) replyPongFromRead(payload []byte) {
	if c.tryWriteControlBounded(opPong, payload) {
		return
	}
	c.pongMu.Lock()
	c.pendingPongLen = copy(c.pendingPong[:], payload)
	c.hasPendingPong.Store(true)
	c.pongMu.Unlock()
}

func (c *conn) flushPendingPongLocked() {
	if !c.hasPendingPong.Load() || c.closed.Load() || c.closeSent.Load() || c.writeErr != nil {
		return
	}
	c.pongMu.Lock()
	if !c.hasPendingPong.Swap(false) {
		c.pongMu.Unlock()
		return
	}
	var payload [125]byte
	n := copy(payload[:], c.pendingPong[:c.pendingPongLen])
	c.pongMu.Unlock()
	_ = c.writeControlBoundedLocked(opPong, payload[:n])
}

func (c *conn) tryWriteControlBounded(opcode byte, payload []byte) bool {
	if !c.writeMu.TryLock() {
		return false
	}
	defer c.writeMu.Unlock()
	if c.closed.Load() || c.writeErr != nil {
		return true
	}
	if opcode != opClose && c.closeSent.Load() {
		return true
	}
	_ = c.writeControlBoundedLocked(opcode, payload)
	return true
}

func (c *conn) writeControlBoundedLocked(opcode byte, payload []byte) error {
	if len(payload) > 125 {
		return errBadControl
	}
	dl := time.Now().Add(ctrlWriteTimeout)
	if rdl := c.userReadDL.Load(); rdl > 0 {
		if t := time.Unix(0, rdl); t.Before(dl) {
			dl = t
		}
	}
	c.writeDLMu.Lock()
	if c.closed.Load() {
		c.writeDLMu.Unlock()
		return net.ErrClosed
	}
	if wdl := c.userWriteDL.Load(); wdl > 0 {
		if t := time.Unix(0, wdl); t.Before(dl) {
			dl = t
		}
	}
	_ = c.raw.SetWriteDeadline(dl)
	c.writeDLMu.Unlock()

	var frame [2 + 4 + 125]byte
	n := encodeClientFrame(frame[:], true, opcode, payload)
	wn, err := iout.WriteFull(c.raw, frame[:n])
	if err != nil && wn > 0 {
		c.writeErr = err
	}

	c.writeDLMu.Lock()
	if !c.closed.Load() {
		var restore time.Time
		if wdl := c.userWriteDL.Load(); wdl > 0 {
			restore = time.Unix(0, wdl)
		}
		_ = c.raw.SetWriteDeadline(restore)
	}
	c.writeDLMu.Unlock()
	return err
}

func frameHeaderLen(payloadLen int) int {
	switch {
	case payloadLen <= 125:
		return 2 + 4
	case payloadLen <= 65535:
		return 4 + 4
	default:
		return 10 + 4
	}
}

func encodeClientFrame(dst []byte, fin bool, opcode byte, payload []byte) int {
	b0 := opcode & opMask
	if fin {
		b0 |= finBit
	}
	dst[0] = b0

	off := 2
	plen := len(payload)
	switch {
	case plen <= 125:
		dst[1] = maskBit | byte(plen)
	case plen <= 65535:
		dst[1] = maskBit | 126
		binary.BigEndian.PutUint16(dst[2:4], uint16(plen))
		off = 4
	default:
		dst[1] = maskBit | 127
		binary.BigEndian.PutUint64(dst[2:10], uint64(plen))
		off = 10
	}

	var mask [4]byte
	binary.LittleEndian.PutUint32(mask[:], rand.Uint32())
	copy(dst[off:off+4], mask[:])
	off += 4

	if plen > 0 {
		maskCopy(dst[off:off+plen], payload, mask)
	}
	return off + plen
}

// maskCopy copies src into dst while applying the 4-byte RFC 6455 masking key,
// processing 8 bytes per iteration using native-endian word XOR.
func maskCopy(dst, src []byte, mask [4]byte) {
	n := len(src)
	if n >= 8 {
		var key8 [8]byte
		copy(key8[0:4], mask[:])
		copy(key8[4:8], mask[:])
		k64 := binary.NativeEndian.Uint64(key8[:])
		i := 0
		for ; i+8 <= n; i += 8 {
			v := binary.NativeEndian.Uint64(src[i:]) ^ k64
			binary.NativeEndian.PutUint64(dst[i:], v)
		}
		for ; i < n; i++ {
			dst[i] = src[i] ^ mask[i&3]
		}
		return
	}
	for i := 0; i < n; i++ {
		dst[i] = src[i] ^ mask[i&3]
	}
}

func (c *conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.writeDLMu.Lock()
		_ = c.raw.SetDeadline(time.Unix(1, 0))
		c.writeDLMu.Unlock()
		err = c.raw.Close()
		c.readMu.Lock()
		c.releaseReadBufLocked()
		c.readMu.Unlock()
	})
	return err
}

func (c *conn) LocalAddr() net.Addr {
	return c.raw.LocalAddr()
}

func (c *conn) RemoteAddr() net.Addr {
	return c.raw.RemoteAddr()
}

func (c *conn) SetDeadline(t time.Time) error {
	ns := common.DeadlineUnixNano(t)
	c.userReadDL.Store(ns)
	c.writeDLMu.Lock()
	c.userWriteDL.Store(ns)
	err := c.raw.SetDeadline(t)
	c.writeDLMu.Unlock()
	return err
}

func (c *conn) SetReadDeadline(t time.Time) error {
	c.userReadDL.Store(common.DeadlineUnixNano(t))
	return c.raw.SetReadDeadline(t)
}

func (c *conn) SetWriteDeadline(t time.Time) error {
	c.writeDLMu.Lock()
	c.userWriteDL.Store(common.DeadlineUnixNano(t))
	err := c.raw.SetWriteDeadline(t)
	c.writeDLMu.Unlock()
	return err
}
