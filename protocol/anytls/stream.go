package anytls

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/infra/socks"
)

const (
	chunkRingSize      = 16
	maxChunkRingSize   = 512
	maxCoalescedBytes  = 128 << 10
)

// chunkRing is a bounded growable ring buffer of pool-backed []byte chunks.
//
// Full is detected by cnt == len(buf); empty by cnt == 0. Consumed slots are
// explicitly nilled so that the pool buffers they reference remain GC-visible.
//
// off tracks the byte offset within buf[head] — the next Read will
// start from buf[head][off] rather than the chunk boundary.
type chunkRing struct {
	buf   [][]byte
	head  int // index of first valid chunk
	tail  int // index of next write position
	cnt   int // number of queued chunks
	off   int // byte offset within buf[head]
	avail int // total unread bytes across all queued chunks (O(1))
}

func (r *chunkRing) push(chunk []byte) bool {
	if r.buf == nil {
		r.buf = make([][]byte, chunkRingSize)
	}
	if r.cnt == len(r.buf) {
		if len(r.buf) >= maxChunkRingSize {
			return false
		}
		newCap := min(len(r.buf)*2, maxChunkRingSize)
		next := make([][]byte, newCap)
		mask := len(r.buf) - 1
		for i := range r.cnt {
			next[i] = r.buf[(r.head+i)&mask]
		}
		r.buf = next
		r.head = 0
		r.tail = r.cnt
	}
	r.buf[r.tail] = chunk
	r.tail = (r.tail + 1) & (len(r.buf) - 1)
	r.cnt++
	r.avail += len(chunk)
	return true
}

// tryAppendTail copies chunk into the spare capacity of the last queued buffer
// when it fits, avoiding consuming an extra ring slot for small frames.
func (r *chunkRing) tryAppendTail(chunk []byte) bool {
	if r.cnt == 0 {
		return false
	}
	lastIdx := (r.tail - 1) & (len(r.buf) - 1)
	last := r.buf[lastIdx]
	if len(last)+len(chunk) > cap(last) {
		return false
	}
	r.buf[lastIdx] = append(last, chunk...)
	r.avail += len(chunk)
	return true
}

// compactAndPush merges all queued unread bytes and extra into a single pooled
// buffer when the ring hits maxChunkRingSize with many tiny chunks (< maxCoalescedBytes),
// preventing packetStream.ReadFromAddrPort from deadlocking on >512 tiny chunks.
func (r *chunkRing) compactAndPush(extra []byte, recycled *[][]byte) bool {
	total := r.avail + len(extra)
	if total > maxCoalescedBytes {
		return false
	}
	merged := pool.GetBuffer(total)
	n := r.readCollect(merged[:r.avail], recycled)
	copy(merged[n:], extra)
	r.buf[0] = merged
	r.head = 0
	r.tail = 1
	r.cnt = 1
	r.off = 0
	r.avail = total
	return true
}

func (r *chunkRing) pop() []byte {
	chunk := r.buf[r.head]
	r.buf[r.head] = nil
	r.head = (r.head + 1) & (len(r.buf) - 1)
	r.cnt--
	r.avail -= len(chunk) - r.off
	r.off = 0
	return chunk
}

func (r *chunkRing) isFull() bool  { return r.cnt >= maxChunkRingSize }
func (r *chunkRing) isEmpty() bool { return r.cnt == 0 }

// peekUint16 reads the next 2 big-endian bytes without consuming or releasing
// any chunk from the ring. Caller must ensure r.available() >= 2.
func (r *chunkRing) peekUint16() uint16 {
	mask := len(r.buf) - 1
	pos := r.head
	off := r.off
	var b [2]byte
	for i := range 2 {
		for off >= len(r.buf[pos]) {
			pos = (pos + 1) & mask
			off = 0
		}
		b[i] = r.buf[pos][off]
		off++
	}
	return binary.BigEndian.Uint16(b[:])
}

// available returns the number of readable bytes across all queued chunks in O(1).
func (r *chunkRing) available() int {
	return r.avail
}

// readCollect copies up to len(p) bytes from the ring into p, consuming them.
// Partially-consumed chunks stay in the ring; fully-consumed chunks are
// appended to *recycled so the caller can return them to the pool AFTER
// releasing readMu. Returns the number of bytes copied.
func (r *chunkRing) readCollect(p []byte, recycled *[][]byte) int {
	total := 0
	for total < len(p) && !r.isEmpty() {
		chunk := r.buf[r.head][r.off:]
		n := copy(p[total:], chunk)
		total += n
		r.off += n
		r.avail -= n
		if r.off >= len(r.buf[r.head]) {
			*recycled = append(*recycled, r.pop())
		}
	}
	return total
}

// read copies up to len(p) bytes from the ring into p, returning consumed
// chunks directly to the pool (kept for direct ring callers/tests).
func (r *chunkRing) read(p []byte) int {
	var buf [8][]byte
	recycled := buf[:0]
	n := r.readCollect(p, &recycled)
	for _, c := range recycled {
		pool.PutBuffer(c)
	}
	return n
}

// drain calls fn on every queued chunk (typically pool.PutBuffer) and
// resets the ring to empty. The underlying array is retained for reuse.
func (r *chunkRing) drain(fn func([]byte)) {
	if r.buf == nil {
		return
	}
	for !r.isEmpty() {
		fn(r.pop())
	}
	r.off = 0
}

type stream struct {
	*session
	id uint32

	writeMu sync.Mutex

	// Chunk-chain receive path: received pool buffers are stored in a ring
	// buffer and returned to the pool when consumed by Read. No extra copy.
	readMu   sync.Mutex
	readRing chunkRing
	readCond *sync.Cond
	readEOF  bool
	readErr  error

	// readDeadline is the deadline for stream.Read calls.
	// A timer fires readCond.Signal when the deadline expires so that
	// Read (which blocks on readCond.Wait) can detect the timeout.
	readDeadline      time.Time
	readDeadlineTimer *time.Timer

	// writeDeadline stores per-stream write deadline as unix nanos (0 = none)
	// so multiplexed streams (e.g. UDP packetStreams sharing d.udpSession)
	// never clobber the underlying session connection's write deadline.
	writeDeadline atomic.Int64

	closed  atomic.Bool
	finSent atomic.Bool
}

func newStream(session *session, id uint32) *stream {
	s := &stream{
		session:  session,
		id:       id,
		readRing: chunkRing{buf: make([][]byte, chunkRingSize)},
	}
	s.readCond = sync.NewCond(&s.readMu)
	return s
}

func (c *stream) Write(b []byte) (n int, err error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(b) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}

	return writeDataFramesForStream(c.session, c, b)
}

func (c *stream) getWriteDeadline() time.Time {
	if ns := c.writeDeadline.Load(); ns != 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

func (c *stream) Read(b []byte) (n int, err error) {
	var recycledStack [8][]byte
	recycled := recycledStack[:0]

	c.readMu.Lock()
	for c.readRing.isEmpty() && !c.readEOF && c.readErr == nil {
		if !c.readDeadline.IsZero() && !time.Now().Before(c.readDeadline) {
			c.readMu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		c.readCond.Wait()
	}
	if c.readErr != nil {
		err = c.readErr
		c.readMu.Unlock()
		return 0, err
	}
	if c.readEOF && c.readRing.isEmpty() {
		c.readMu.Unlock()
		return 0, io.EOF
	}

	n = c.readRing.readCollect(b, &recycled)
	c.readCond.Signal() // wake a blocked pushData
	c.readMu.Unlock()

	for _, buf := range recycled {
		pool.PutBuffer(buf)
	}
	return n, nil
}

var _ io.WriterTo = (*stream)(nil)

// WriteTo implements io.WriterTo, popping pooled chunks under readMu and
// writing + returning each buffer to the pool outside the lock (eliminating
// the intermediate io.Copy buffer copy).
func (c *stream) WriteTo(w io.Writer) (written int64, err error) {
	for {
		c.readMu.Lock()
		for c.readRing.isEmpty() && !c.readEOF && c.readErr == nil {
			if !c.readDeadline.IsZero() && !time.Now().Before(c.readDeadline) {
				c.readMu.Unlock()
				return written, os.ErrDeadlineExceeded
			}
			c.readCond.Wait()
		}
		if c.readErr != nil {
			err = c.readErr
			c.readMu.Unlock()
			return written, err
		}
		if c.readEOF && c.readRing.isEmpty() {
			c.readMu.Unlock()
			return written, nil
		}

		off := c.readRing.off
		chunk := c.readRing.pop()
		c.readCond.Signal() // wake a blocked pushData
		c.readMu.Unlock()

		payload := chunk[off:]
		nw, werr := w.Write(payload)
		written += int64(nw)
		pool.PutBuffer(chunk)
		if werr != nil {
			return written, werr
		}
		if nw != len(payload) {
			return written, io.ErrShortWrite
		}
	}
}

// pushData takes ownership of chunk (a pool buffer) and delivers it to the stream.
// The caller must not use chunk after this call.
func (c *stream) pushData(chunk []byte) {
	c.readMu.Lock()
	for {
		if c.readEOF || c.readErr != nil {
			c.readMu.Unlock()
			pool.PutBuffer(chunk)
			return
		}
		if c.readRing.tryAppendTail(chunk) {
			c.readCond.Signal()
			c.readMu.Unlock()
			pool.PutBuffer(chunk)
			return
		}
		if c.readRing.push(chunk) {
			c.readCond.Signal()
			c.readMu.Unlock()
			return
		}
		var recycled [][]byte
		if c.readRing.compactAndPush(chunk, &recycled) {
			c.readCond.Signal()
			c.readMu.Unlock()
			pool.PutBuffer(chunk)
			for _, b := range recycled {
				pool.PutBuffer(b)
			}
			return
		}
		c.readCond.Wait()
	}
}

// terminate drains queued chunks and signals fatal error.
// Called from session.Close() while holding streamLock.
func (c *stream) terminate() {
	c.readMu.Lock()
	c.stopReadDeadlineTimer()
	if c.readErr == nil {
		c.readErr = net.ErrClosed
	}
	c.readEOF = true
	c.readCond.Broadcast()
	c.drainChunks()
	c.readMu.Unlock()
}

// closeRead drains unread chunks and marks EOF. Used when the stream is
// closed locally or remotely — any buffered data is discarded since the
// caller has no way to read it anymore.
func (c *stream) closeRead() {
	c.readMu.Lock()
	c.stopReadDeadlineTimer()
	c.drainChunks()
	c.readEOF = true
	c.readCond.Broadcast()
	c.readMu.Unlock()
}

// stopReadDeadlineTimer stops the read deadline timer without discarding it
// so it can be reused on the next SetReadDeadline call.
// Must be called with readMu held.
func (c *stream) stopReadDeadlineTimer() {
	c.readDeadline = time.Time{}
	if c.readDeadlineTimer != nil {
		c.readDeadlineTimer.Stop()
	}
}

// drainChunks returns all unread chunk buffers to the pool.
// Must be called with readMu held.
func (c *stream) drainChunks() {
	c.readRing.drain(pool.PutBuffer)
}

// remoteReject tears down a stream refused by the server via cmdSYNACK error
// without blocking session.run() on stream.writeMu / cmdFIN writes.
func (c *stream) remoteReject() {
	if c.closed.CompareAndSwap(false, true) {
		c.finSent.Store(true)
		c.session.removeStream(c.id)
		c.closeRead()
	}
}

func (c *stream) remoteClose() {
	if c.closed.CompareAndSwap(false, true) {
		c.session.removeStream(c.id)
		// A remote FIN only ends the data stream: chunks queued before the
		// FIN were sent before it and must stay readable. Mark EOF without
		// draining; Read returns io.EOF once the ring runs dry. (Local Close
		// keeps closeRead, which discards.)
		c.readMu.Lock()
		c.stopReadDeadlineTimer()
		c.readEOF = true
		c.readCond.Broadcast()
		c.readMu.Unlock()
	}
}

func (c *stream) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		// Unblock session.run() before writing FIN so a full readRing cannot
		// stall the session read loop while FIN blocks up to frameWriteTimeout.
		c.closeRead()
		if c.finSent.CompareAndSwap(false, true) {
			c.writeMu.Lock()
			frame := newFrame(cmdFIN, c.id)
			// Carry its own deadline: a naked write inherits the conn's
			// lingering deadline, which is expired after five idle seconds
			// — the FIN then fails silently and the server keeps a ghost
			// stream (its relay parked on a never-closing upstream).
			_, _ = writeFrameWithDeadline(c.session, frame, time.Now().Add(frameWriteTimeout))
			c.writeMu.Unlock()
		}
		// Remove the stream only after FIN has been sent so the session is not
		// recycled or closed as idle before the peer receives cmdFIN.
		c.session.removeStream(c.id)
	}
	return nil
}

func (c *stream) CloseWrite() error {
	// The sing-anytls server never sends FIN in response to a client-
	// initiated close (closeLocally consumes dieOnce, blocking the
	// closeWithError -> streamClosed -> cmdFIN path).  Waiting for the
	// server to reply is therefore pointless — close the stream fully
	// and return the session to the idle pool immediately.
	return c.Close()
}

func (c *stream) LocalAddr() net.Addr {
	return c.session.conn.LocalAddr()
}

func (c *stream) RemoteAddr() net.Addr {
	return c.session.conn.RemoteAddr()
}

func (c *stream) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

// SetReadDeadline arms a timer that signals the read condition variable when
// the deadline expires, so that Read (which blocks on readCond.Wait) can
// detect the timeout. The timer is created once and reused via Reset.
func (c *stream) SetReadDeadline(t time.Time) error {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.readDeadline = t
	if t.IsZero() || c.closed.Load() || c.readEOF || c.readErr != nil {
		c.stopReadDeadlineTimer()
		return nil
	}
	dur := time.Until(t)
	if dur <= 0 {
		// Stop any armed timer without clearing c.readDeadline: Read/WriteTo
		// must observe the expired timestamp and return os.ErrDeadlineExceeded.
		if c.readDeadlineTimer != nil {
			c.readDeadlineTimer.Stop()
		}
		c.readCond.Broadcast()
		return nil
	}
	if c.readDeadlineTimer == nil {
		c.readDeadlineTimer = time.AfterFunc(dur, func() {
			c.readMu.Lock()
			if c.closed.Load() || c.readEOF || c.readErr != nil || c.readDeadline.IsZero() {
				c.readMu.Unlock()
				return
			}
			if rem := time.Until(c.readDeadline); rem > 0 {
				if c.readDeadlineTimer != nil {
					c.readDeadlineTimer.Reset(rem)
				}
				c.readMu.Unlock()
				return
			}
			c.readCond.Broadcast()
			c.readMu.Unlock()
		})
	} else {
		c.readDeadlineTimer.Reset(dur)
	}
	return nil
}

func deadlineUnixNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	const maxSec = math.MaxInt64 / int64(time.Second)
	const maxNsec = math.MaxInt64 % int64(time.Second)
	sec := t.Unix()
	if sec < 0 || (sec == 0 && t.Nanosecond() <= 0) {
		return 1
	}
	if sec > maxSec || (sec == maxSec && int64(t.Nanosecond()) >= maxNsec) {
		return math.MaxInt64
	}
	return t.UnixNano()
}

func (c *stream) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.Store(deadlineUnixNano(t))
	if c.session != nil {
		return c.session.updateActiveStreamWriteDeadline(c.id, t)
	}
	return nil
}

type packetStream struct {
	*stream

	addr netip.AddrPort
	// udpWriteAddr records that the first (addressed) frame was sent, so later
	// packets use the address-less framing the server expects. Guarded by
	// writeMu, and only set once that first write succeeded -- marking it
	// before the write would pin a stream whose first frame failed to the
	// wrong framing, which the server can never parse.
	udpWriteAddr bool
	// writeBroken is set under writeMu if a multi-frame (>32 KiB) UDP datagram
	// fails after writing at least one frame, leaving the stream off a
	// length-prefixed datagram boundary.
	writeBroken bool
}

func (ps *packetStream) ReadFrom(p []byte) (int, net.Addr, error) {
	n, ap, err := ps.ReadFromAddrPort(p)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

func (ps *packetStream) ReadFromAddrPort(p []byte) (int, netip.AddrPort, error) {
	if ps.closed.Load() {
		return 0, netip.AddrPort{}, net.ErrClosed
	}
	var recycledStack [8][]byte
	recycled := recycledStack[:0]

	ps.readMu.Lock()

	// Wait for the 2-byte length prefix.
	for ps.readRing.available() < 2 && !ps.readEOF && ps.readErr == nil {
		if !ps.readDeadline.IsZero() && !time.Now().Before(ps.readDeadline) {
			ps.readMu.Unlock()
			return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
		}
		ps.readCond.Wait()
	}
	if ps.readErr != nil {
		err := ps.readErr
		ps.readMu.Unlock()
		return 0, netip.AddrPort{}, err
	}
	if ps.readRing.available() < 2 {
		ps.readMu.Unlock()
		return 0, netip.AddrPort{}, io.EOF
	}

	// Peek the 2-byte length prefix without popping or returning chunks to the
	// pool, so neither ErrShortBuffer nor a mid-datagram readDeadline timeout
	// can corrupt the ring or desynchronize framing.
	length := int(ps.readRing.peekUint16())
	if len(p) < length {
		ps.readMu.Unlock()
		return 0, netip.AddrPort{}, io.ErrShortBuffer
	}

	// Wait for the full framed datagram (2-byte length prefix + payload).
	need := 2 + length
	for ps.readRing.available() < need && !ps.readEOF && ps.readErr == nil {
		if !ps.readDeadline.IsZero() && !time.Now().Before(ps.readDeadline) {
			ps.readMu.Unlock()
			return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
		}
		ps.readCond.Wait()
	}
	if ps.readErr != nil {
		err := ps.readErr
		ps.readMu.Unlock()
		return 0, netip.AddrPort{}, err
	}
	if ps.readRing.available() < need {
		ps.readMu.Unlock()
		return 0, netip.AddrPort{}, io.ErrUnexpectedEOF
	}

	var lenBuf [2]byte
	ps.readRing.readCollect(lenBuf[:], &recycled)
	n := ps.readRing.readCollect(p[:length], &recycled)
	ps.readCond.Broadcast() // wake a blocked pushData (ring may have been full)
	ps.readMu.Unlock()

	for _, buf := range recycled {
		pool.PutBuffer(buf)
	}
	return n, ps.addr, nil
}

func ToAddrPort(addr net.Addr) (netip.AddrPort, error) {
	switch v := addr.(type) {
	case *net.UDPAddr:
		return v.AddrPort(), nil
	case *net.TCPAddr:
		return v.AddrPort(), nil
	default:
		return netip.ParseAddrPort(addr.String())
	}
}

func (ps *packetStream) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	ap, err := ToAddrPort(addr)
	if err != nil {
		return 0, err
	}
	return ps.WriteToAddrPort(p, ap)
}

func (ps *packetStream) WriteToAddrPort(p []byte, ap netip.AddrPort) (n int, err error) {
	if len(p) > math.MaxUint16 {
		return 0, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	if ps.closed.Load() {
		return 0, net.ErrClosed
	}
	var desynced bool
	defer func() {
		if desynced {
			_ = ps.Close()
		}
	}()
	ps.writeMu.Lock()
	defer ps.writeMu.Unlock()
	if ps.closed.Load() || ps.writeBroken {
		return 0, net.ErrClosed
	}

	if !ps.udpWriteAddr {
		addr := ap.Addr().Unmap()
		if !addr.IsValid() {
			return 0, netproxy.DatagramDropped(errors.New("anytls: invalid UDP destination address"))
		}
		var tgtAddrLen int
		if addr.Is4() {
			tgtAddrLen = 7 // ATYP(1) + IPv4(4) + Port(2)
		} else {
			tgtAddrLen = 19 // ATYP(1) + IPv6(16) + Port(2)
		}
		udpLen := 1 + tgtAddrLen + 2 + len(p)
		if udpLen <= maxFramePayloadSize {
			// Single-buffer encode: anytls PSH header + UDP addr header + payload.
			buf := pool.GetBuffer(headerOverHeadSize + udpLen)
			defer pool.PutBuffer(buf)
			buf[0] = cmdPSH
			binary.BigEndian.PutUint32(buf[1:], ps.id)
			binary.BigEndian.PutUint16(buf[5:], uint16(udpLen))
			data := buf[headerOverHeadSize:]
			data[0] = 1
			if addr.Is4() {
				data[1] = socks.ATypIP4
				ip4 := addr.As4()
				copy(data[2:6], ip4[:])
				binary.BigEndian.PutUint16(data[6:8], ap.Port())
			} else {
				data[1] = socks.ATypIP6
				ip16 := addr.As16()
				copy(data[2:18], ip16[:])
				binary.BigEndian.PutUint16(data[18:20], ap.Port())
			}
			binary.BigEndian.PutUint16(data[1+tgtAddrLen:], uint16(len(p)))
			copy(data[1+tgtAddrLen+2:], p)
			if _, err := ps.session.writeConnWithStreamDeadline(buf, ps.id, ps.getWriteDeadline); err != nil {
				return 0, err
			}
			ps.udpWriteAddr = true
			return len(p), nil
		}
		data := pool.GetBuffer(udpLen)
		defer pool.PutBuffer(data)
		data[0] = 1
		if addr.Is4() {
			data[1] = socks.ATypIP4
			ip4 := addr.As4()
			copy(data[2:6], ip4[:])
			binary.BigEndian.PutUint16(data[6:8], ap.Port())
		} else {
			data[1] = socks.ATypIP6
			ip16 := addr.As16()
			copy(data[2:18], ip16[:])
			binary.BigEndian.PutUint16(data[18:20], ap.Port())
		}
		binary.BigEndian.PutUint16(data[1+tgtAddrLen:], uint16(len(p)))
		copy(data[1+tgtAddrLen+2:], p)

		nw, err := writeDataFramesForStream(ps.session, ps.stream, data)
		if err != nil {
			if nw > 0 {
				ps.writeBroken = true
				desynced = true
			}
			return 0, err
		}
		ps.udpWriteAddr = true
		return len(p), nil
	}

	udpLen := 2 + len(p)
	if udpLen <= maxFramePayloadSize {
		// Single-buffer encode: anytls PSH header + 2-byte length + payload.
		buf := pool.GetBuffer(headerOverHeadSize + udpLen)
		defer pool.PutBuffer(buf)
		buf[0] = cmdPSH
		binary.BigEndian.PutUint32(buf[1:], ps.id)
		binary.BigEndian.PutUint16(buf[5:], uint16(udpLen))
		binary.BigEndian.PutUint16(buf[headerOverHeadSize:], uint16(len(p)))
		copy(buf[headerOverHeadSize+2:], p)
		if _, err := ps.session.writeConnWithStreamDeadline(buf, ps.id, ps.getWriteDeadline); err != nil {
			return 0, err
		}
		return len(p), nil
	}

	data := pool.GetBuffer(udpLen)
	defer pool.PutBuffer(data)
	binary.BigEndian.PutUint16(data, uint16(len(p)))
	copy(data[2:], p)

	nw, err := writeDataFramesForStream(ps.session, ps.stream, data)
	if err != nil {
		if nw > 0 {
			ps.writeBroken = true
			desynced = true
		}
		return 0, err
	}
	return len(p), nil
}
