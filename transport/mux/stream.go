package mux

import (
	"encoding/binary"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/pool"
)

// maxStreamBuffer is the maximum number of bytes a stream's queue can hold
// before readData blocks, providing TCP backpressure.
const (
	maxStreamBuffer  = 256 * 1024
	maxReadChunkSize = 32 * 1024
	initRingCap      = 8
)

// bufChunk is a value entry in the stream's circular ring buffer, avoiding
// per-chunk &bufNode{} heap allocations.
type bufChunk struct {
	buf []byte // pooled buffer, len = valid bytes in this chunk
	off int    // bytes already consumed by Read
}

type stream struct {
	session *session
	id      uint16

	readMu     sync.Mutex
	ring       []bufChunk
	ringHead   int
	ringCount  int
	queued     int // total unread bytes across all chunks
	readEOF    bool
	readErr    error
	readCond   *sync.Cond
	dataLenBuf [2]byte // only touched by session.run

	closed  atomic.Bool
	finSent atomic.Bool

	// Per-stream deadlines. readDeadline is a time.Time (preserving monotonic
	// clock) guarded by readMu; readTimerMu protects readTimer (lock order:
	// readTimerMu -> readMu). writeDeadline uses atomic unix nano on the
	// hot Write path.
	readDeadline  time.Time
	readTimer     *time.Timer
	readTimerMu   sync.Mutex
	writeDeadline atomic.Int64 // unix nano, 0 = none
}

// deadlineNano converts a time.Time to unix nano (0 means no deadline).
// Timestamps at or before the Unix epoch (including pre-1678 dates where
// UnixNano wraps) clamp to 1 so they stay expired, and far-future timestamps
// beyond int64 unixnano range (>2262) clamp to math.MaxInt64 so they never
// wrap negative and expire early.
func deadlineNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	const maxSec = math.MaxInt64 / int64(time.Second)
	const maxNsec = math.MaxInt64 % int64(time.Second)
	sec := t.Unix()
	if sec <= 0 {
		return 1
	}
	if sec > maxSec || (sec == maxSec && int64(t.Nanosecond()) >= maxNsec) {
		return math.MaxInt64
	}
	return t.UnixNano()
}

// errTimeout implements net.Error with Timeout()=true.
type errTimeout struct{}

func (e *errTimeout) Error() string   { return "i/o timeout" }
func (e *errTimeout) Timeout() bool   { return true }
func (e *errTimeout) Temporary() bool { return false }

func newStream(s *session, id uint16) *stream {
	st := &stream{
		session: s,
		id:      id,
	}
	st.readCond = sync.NewCond(&st.readMu)
	return st
}

// pushChunk appends a pooled buffer to the ring. Caller must hold readMu.
func (st *stream) pushChunk(buf []byte) {
	if len(st.ring) == 0 {
		st.ring = make([]bufChunk, initRingCap)
	} else if st.ringCount == len(st.ring) {
		next := make([]bufChunk, len(st.ring)*2)
		mask := len(st.ring) - 1
		for i := range st.ringCount {
			next[i] = st.ring[(st.ringHead+i)&mask]
		}
		st.ring = next
		st.ringHead = 0
	}
	tail := (st.ringHead + st.ringCount) & (len(st.ring) - 1)
	st.ring[tail] = bufChunk{buf: buf}
	st.ringCount++
	st.queued += len(buf)
}

// readData reads a single data frame from reader: first the 2-byte length,
// then the payload in up to 32 KiB chunks into the value ring buffer.
// Blocks if queued >= maxStreamBuffer until Read() drains data or the stream closes.
func (st *stream) readData(reader io.Reader) error {
	if _, err := io.ReadFull(reader, st.dataLenBuf[:]); err != nil {
		return err
	}
	remain := int(binary.BigEndian.Uint16(st.dataLenBuf[:]))
	for remain > 0 {
		st.readMu.Lock()
		for st.queued >= maxStreamBuffer && st.readErr == nil {
			st.readCond.Wait()
		}
		if st.readErr != nil {
			st.readMu.Unlock()
			if _, err := io.CopyN(io.Discard, reader, int64(remain)); err != nil {
				return err
			}
			return nil
		}
		st.readMu.Unlock()

		chunk := min(remain, maxReadChunkSize)
		buf := pool.GetBuffer(chunk)
		if _, err := io.ReadFull(reader, buf); err != nil {
			pool.PutBuffer(buf)
			return err
		}

		st.readMu.Lock()
		if st.readErr != nil {
			st.readMu.Unlock()
			pool.PutBuffer(buf)
			remain -= chunk
			if remain > 0 {
				if _, err := io.CopyN(io.Discard, reader, int64(remain)); err != nil {
					return err
				}
			}
			return nil
		}
		st.pushChunk(buf)
		remain -= chunk
		st.readCond.Signal()
		st.readMu.Unlock()
	}
	return nil
}

// drainQueue returns all queued pool buffers and resets the ring.
// Must be called with readMu held.
func (st *stream) drainQueue() {
	if len(st.ring) > 0 {
		mask := len(st.ring) - 1
		for st.ringCount > 0 {
			c := st.ring[st.ringHead]
			st.ring[st.ringHead] = bufChunk{}
			st.ringHead = (st.ringHead + 1) & mask
			st.ringCount--
			pool.PutBuffer(c.buf)
		}
	}
	st.ringHead = 0
	st.queued = 0
}

func (st *stream) closeRemote() {
	st.readMu.Lock()
	st.readEOF = true
	st.readCond.Broadcast()
	st.readMu.Unlock()
}

func (st *stream) terminate() {
	st.readMu.Lock()
	if st.readErr == nil {
		st.readErr = net.ErrClosed
	}
	st.readEOF = true
	st.drainQueue()
	st.readCond.Broadcast()
	st.readMu.Unlock()
	st.clearReadTimer()
}

func (st *stream) clearReadTimer() {
	st.readTimerMu.Lock()
	defer st.readTimerMu.Unlock()
	if st.readTimer != nil {
		st.readTimer.Stop()
		st.readTimer = nil
	}
}

func (st *stream) Read(b []byte) (n int, err error) {
	if st.closed.Load() {
		return 0, net.ErrClosed
	}

	var recycledStack [8][]byte
	recycled := recycledStack[:0]

	st.readMu.Lock()
	for st.ringCount == 0 && !st.readEOF && st.readErr == nil {
		if !st.readDeadline.IsZero() && !time.Now().Before(st.readDeadline) {
			st.readMu.Unlock()
			return 0, &errTimeout{}
		}
		st.readCond.Wait()
	}

	if st.readErr != nil {
		st.drainQueue()
		err = st.readErr
		st.readMu.Unlock()
		return 0, err
	}
	if st.readEOF && st.ringCount == 0 {
		st.readMu.Unlock()
		return 0, io.EOF
	}

	mask := len(st.ring) - 1
	for st.ringCount > 0 && n < len(b) {
		node := &st.ring[st.ringHead]
		m := copy(b[n:], node.buf[node.off:])
		n += m
		node.off += m
		st.queued -= m

		if node.off == len(node.buf) {
			recycled = append(recycled, node.buf)
			*node = bufChunk{}
			st.ringHead = (st.ringHead + 1) & mask
			st.ringCount--
		}
	}

	// Wake up readData — it may be blocked waiting for queue space.
	st.readCond.Signal()
	st.readMu.Unlock()

	for _, buf := range recycled {
		pool.PutBuffer(buf)
	}
	return n, nil
}

var _ io.WriterTo = (*stream)(nil)

// WriteTo implements io.WriterTo, popping pooled chunks under readMu and
// writing + returning each buffer to the pool outside the lock (eliminating
// the extra 32 KiB copy in io.Copy).
func (st *stream) WriteTo(w io.Writer) (written int64, err error) {
	for {
		if st.closed.Load() {
			return written, net.ErrClosed
		}
		st.readMu.Lock()
		for st.ringCount == 0 && !st.readEOF && st.readErr == nil {
			if !st.readDeadline.IsZero() && !time.Now().Before(st.readDeadline) {
				st.readMu.Unlock()
				return written, &errTimeout{}
			}
			st.readCond.Wait()
		}
		if st.readErr != nil {
			st.drainQueue()
			err = st.readErr
			st.readMu.Unlock()
			return written, err
		}
		if st.readEOF && st.ringCount == 0 {
			st.readMu.Unlock()
			return written, nil
		}

		node := st.ring[st.ringHead]
		st.ring[st.ringHead] = bufChunk{}
		st.ringHead = (st.ringHead + 1) & (len(st.ring) - 1)
		st.ringCount--
		rem := len(node.buf) - node.off
		st.queued -= rem
		st.readCond.Signal()
		st.readMu.Unlock()

		nw, werr := w.Write(node.buf[node.off:])
		written += int64(nw)
		pool.PutBuffer(node.buf)
		if werr != nil {
			return written, werr
		}
		if nw != rem {
			return written, io.ErrShortWrite
		}
	}
}

func (st *stream) Write(b []byte) (n int, err error) {
	if st.closed.Load() || st.finSent.Load() {
		return 0, net.ErrClosed
	}

	if dl := st.writeDeadline.Load(); dl != 0 && time.Now().UnixNano() > dl {
		return 0, &errTimeout{}
	}

	n, err = st.session.writeDataWithDeadline(st.id, b, &st.writeDeadline)
	return n, err
}

func (st *stream) Close() error {
	if st.closed.CompareAndSwap(false, true) {
		st.clearReadTimer()
		st.session.removeStream(st.id)
		st.closeRemote()

		// Drain queue and set readErr BEFORE writeEnd so session.run() blocked
		// in readData (backpressure) unblocks immediately instead of stalling
		// all other streams while writeEnd waits on the underlying TCP conn.
		st.readMu.Lock()
		if st.readErr == nil {
			st.readErr = net.ErrClosed
		}
		st.drainQueue()
		st.readCond.Broadcast()
		st.readMu.Unlock()

		if st.finSent.CompareAndSwap(false, true) {
			_ = st.session.writeEnd(st.id)
		}
	}
	return nil
}

func (st *stream) CloseWrite() error {
	if st.finSent.CompareAndSwap(false, true) {
		_ = st.session.writeEnd(st.id)
	}
	return nil
}

func (st *stream) LocalAddr() net.Addr {
	return st.session.conn.LocalAddr()
}

func (st *stream) RemoteAddr() net.Addr {
	return st.session.conn.RemoteAddr()
}

func (st *stream) SetDeadline(t time.Time) error {
	st.SetReadDeadline(t)
	st.SetWriteDeadline(t)
	return nil
}

func (st *stream) SetReadDeadline(t time.Time) error {
	st.readTimerMu.Lock()
	defer st.readTimerMu.Unlock()

	if st.readTimer != nil {
		st.readTimer.Stop()
	}

	st.readMu.Lock()
	st.readDeadline = t

	if t.IsZero() {
		st.readTimer = nil
		st.readMu.Unlock()
		return nil
	}

	dur := time.Until(t)
	if dur <= 0 {
		st.readTimer = nil
		st.readCond.Broadcast()
		st.readMu.Unlock()
		return nil
	}
	if st.closed.Load() || st.readEOF || st.readErr != nil {
		st.readTimer = nil
		st.readMu.Unlock()
		return nil
	}
	st.readMu.Unlock()

	if st.readTimer == nil {
		st.readTimer = time.AfterFunc(dur, st.readTimerCallback)
	} else {
		st.readTimer.Reset(dur)
	}

	return nil
}

func (st *stream) readTimerCallback() {
	st.readTimerMu.Lock()
	defer st.readTimerMu.Unlock()
	st.readMu.Lock()
	if st.closed.Load() || st.readEOF || st.readErr != nil || st.readDeadline.IsZero() {
		st.readMu.Unlock()
		return
	}
	if rem := time.Until(st.readDeadline); rem > 0 {
		st.readMu.Unlock()
		if st.readTimer != nil {
			st.readTimer.Reset(rem)
		}
		return
	}
	st.readCond.Broadcast()
	st.readMu.Unlock()
}

func (st *stream) SetWriteDeadline(t time.Time) error {
	st.writeDeadline.Store(deadlineNano(t))
	return nil
}
