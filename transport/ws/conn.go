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
	// split into RFC 6455 continuation fragments reusing one 64 KiB buffer.
	maxWriteFramePayload = 65536 - 14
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

	readMu    sync.Mutex
	rbuf      []byte // pooled read scratch; nil whenever rpos == rend
	rpos      int
	rend      int
	readErr   error // deferred error observed alongside n > 0 bytes
	remaining int64 // unread bytes left in current data frame
	inMessage bool  // true while inside a multi-frame fragmented data message

	writeMu   sync.Mutex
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

// fillReadBufLocked refills c.rbuf with at least one byte from c.raw.
// Caller must hold c.readMu and ensure c.rpos == c.rend.
func (c *conn) fillReadBufLocked() error {
	if c.readErr != nil {
		err := c.readErr
		c.readErr = nil
		return err
	}
	if c.rbuf == nil {
		c.rbuf = pool.GetBuffer(readBufSize)
	}
	c.rpos = 0
	c.rend = 0
	for {
		n, err := c.raw.Read(c.rbuf)
		if n > 0 {
			c.rend = n
			if err != nil {
				c.readErr = err
			}
			return nil
		}
		if err != nil {
			c.releaseReadBufLocked()
			return err
		}
	}
}

// readExactLocked reads exactly len(dst) bytes from the buffered stream.
// Caller must hold c.readMu.
func (c *conn) readExactLocked(dst []byte) error {
	off := 0
	for off < len(dst) {
		if c.rpos < c.rend {
			n := copy(dst[off:], c.rbuf[c.rpos:c.rend])
			c.rpos += n
			off += n
			if c.rpos == c.rend {
				c.releaseReadBufLocked()
			}
			continue
		}
		if err := c.fillReadBufLocked(); err != nil {
			if off > 0 && errors.Is(err, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return nil
}

// nextDataFrameLocked advances past any control frames (Ping/Pong/Close) until
// a non-empty data frame header has been parsed into c.remaining.
// Caller must hold c.readMu.
func (c *conn) nextDataFrameLocked() error {
	var hdr [10]byte
	for {
		if err := c.readExactLocked(hdr[:2]); err != nil {
			return err
		}
		b0, b1 := hdr[0], hdr[1]
		if b0&rsvMask != 0 {
			return errReservedBits
		}
		if b1&maskBit != 0 {
			return errMaskedServer
		}
		fin := b0&finBit != 0
		opcode := b0 & opMask
		plen := int64(b1 & lenMask)

		switch plen {
		case 126:
			if err := c.readExactLocked(hdr[2:4]); err != nil {
				return err
			}
			plen = int64(binary.BigEndian.Uint16(hdr[2:4]))
		case 127:
			if err := c.readExactLocked(hdr[2:10]); err != nil {
				return err
			}
			rawLen := binary.BigEndian.Uint64(hdr[2:10])
			if rawLen&(1<<63) != 0 {
				return errInvalidLength
			}
			plen = int64(rawLen)
		}

		// Control frames (opcode 0x8..0xF) may be interleaved inside fragmented
		// data messages and must be unfragmented with payload <= 125 bytes.
		if opcode&0x08 != 0 {
			if !fin || plen > 125 {
				return errBadControl
			}
			var ctrl [125]byte
			if plen > 0 {
				if err := c.readExactLocked(ctrl[:plen]); err != nil {
					return err
				}
			}
			switch opcode {
			case opPing:
				// RFC 6455 §5.5.3: reply to Ping with Pong carrying identical payload.
				_ = c.writeControl(opPong, ctrl[:plen])
			case opPong:
				// Unsolicited or solicited Pong: ignore.
			case opClose:
				if plen == 1 {
					return errBadControl
				}
				if c.closeSent.CompareAndSwap(false, true) {
					if plen >= 2 {
						_ = c.writeControl(opClose, ctrl[:2])
					} else {
						_ = c.writeControl(opClose, nil)
					}
				}
				c.releaseReadBufLocked()
				return io.EOF
			default:
				return fmt.Errorf("%w: unknown control opcode %d", errProtocol, opcode)
			}
			continue
		}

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
	if len(p) == 0 {
		return 0, nil
	}

	if c.remaining == 0 {
		if err := c.nextDataFrameLocked(); err != nil {
			if c.closed.Load() {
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
		c.rpos += n
		c.remaining -= int64(n)
		if c.rpos == c.rend {
			c.releaseReadBufLocked()
		}
		return n, nil
	}

	if c.readErr != nil {
		err := c.readErr
		c.readErr = nil
		return 0, err
	}

	// Zero-copy fast path: read remaining frame body directly into caller's p.
	n, err := c.raw.Read(p[:want])
	c.remaining -= int64(n)
	if n > 0 && err != nil {
		c.readErr = err
		return n, nil
	}
	return n, err
}

func (c *conn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.writeBinaryLocked(b)
}

// writeBinaryLocked writes b as one binary WebSocket message (fragmented into
// <= maxWriteFramePayload chunks if larger than a 64 KiB pooled buffer).
// Caller must hold c.writeMu.
func (c *conn) writeBinaryLocked(b []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(b) == 0 {
		return 0, nil
	}

	if len(b) <= maxWriteFramePayload {
		hdrLen := frameHeaderLen(len(b))
		buf := pool.GetBuffer(hdrLen + len(b))
		n := encodeClientFrame(buf, true, opBinary, b)
		_, err := iout.WriteFull(c.raw, buf[:n])
		pool.PutBuffer(buf)
		if err != nil {
			return 0, err
		}
		return len(b), nil
	}

	buf := pool.GetBuffer(65536)
	defer pool.PutBuffer(buf)

	written := 0
	for written < len(b) {
		end := min(written+maxWriteFramePayload, len(b))
		chunk := b[written:end]
		opcode := opContinuation
		if written == 0 {
			opcode = opBinary
		}
		fin := end == len(b)
		n := encodeClientFrame(buf, fin, opcode, chunk)
		if _, err := iout.WriteFull(c.raw, buf[:n]); err != nil {
			return written, err
		}
		written = end
	}
	return written, nil
}

func (c *conn) writeControl(opcode byte, payload []byte) error {
	if len(payload) > 125 {
		return errBadControl
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	var frame [2 + 4 + 125]byte
	n := encodeClientFrame(frame[:], true, opcode, payload)
	_, err := iout.WriteFull(c.raw, frame[:n])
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
		_ = c.raw.SetDeadline(time.Now())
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
	return c.raw.SetDeadline(t)
}

func (c *conn) SetReadDeadline(t time.Time) error {
	return c.raw.SetReadDeadline(t)
}

func (c *conn) SetWriteDeadline(t time.Time) error {
	return c.raw.SetWriteDeadline(t)
}
