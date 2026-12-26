// Package coalesce batches the ciphertext records a TLS/utls layer emits
// per application write into a single socket write. crypto/tls and utls
// both issue one underlying Write per TLS record; without coalescing a
// 32KB application write costs three write syscalls. The drain points are
// designed around three invariants proven on the anytls path:
//
//   - Read flushes first: every write-then-wait-for-peer pattern (TLS
//     handshake waiting for ServerHello, KeyUpdate responses, alerts)
//     sends writes through the coalescer and then blocks on a read.
//   - Explicit Flush after each framed write burst covers write-only
//     streams that never read.
//   - Close flushes close_notify before closing.
//
// Port of koutbound 723da22 + e3596a5.
package coalesce

import (
	"math"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
)

// Conn sits between crypto/tls and the real socket. crypto/tls writes
// one syscall per TLS record (91.5k write syscalls per GB at 32KB frames: two
// full 16KB records plus an orphan ~7B one). This layer accumulates the
// ciphertext records produced by a single upper-layer write burst and flushes
// them with one socket write, cutting syscalls per 32KB frame from three to
// one.
//
// Contract with the caller: the anytls session flushes after each framed
// write burst and on Close, so data never sits buffered past the caller's
// write return. Errors surface at flush time, which is safe: TLS cannot
// resume after a partial record write anyway.
type Conn struct {
	net.Conn

	mu        sync.Mutex
	buf       []byte
	lastBurst int
	closed    bool

	pending atomic.Int32
	wdNano  atomic.Int64 // write deadline as unix nanoseconds; 0 = none
}

func New(c net.Conn) *Conn {
	return &Conn{Conn: c}
}

// Write accumulates ciphertext and reports full success. The bytes are copied
// because crypto/tls reuses its record output buffers after Write returns.
//
// The backing storage comes from pool.GetBuffer and is returned to the pool on
// every Flush, so buffers recycle across connections instead of each TLS
// connection keeping a burst-sized allocation alive until GC (the top
// alloc_space site in dae_ppdn heap profiles: coalesce.(*Conn).Write). The
// buffer is never append-grown past its pooled capacity: growth goes through
// swapBuf so pooled slices keep their power-of-2 cap, as pool.PutBuffer
// requires.
func (c *Conn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	need := len(c.buf) + len(p)
	if need > cap(c.buf) {
		allocSize := need
		if len(c.buf) == 0 && c.lastBurst > allocSize {
			allocSize = c.lastBurst
		}
		c.swapBuf(allocSize)
	}
	c.buf = append(c.buf, p...)
	n := len(c.buf)
	c.pending.Store(int32(n))
	c.mu.Unlock()
	if n > bufHardLimit {
		// Self-defense: if a caller ever forgets to flush, flush immediately
		// and propagate any write/deadline error rather than dropping ciphertext.
		if err := c.Flush(); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

const bufHardLimit = 128 << 10

// swapBuf replaces the backing buffer with a pooled one of at least n bytes,
// preserving any pending bytes without transiently zeroing c.pending.
// Called with c.mu held.
func (c *Conn) swapBuf(n int) {
	newBuf := pool.GetBuffer(n)[:len(c.buf)]
	copy(newBuf, c.buf)
	if c.buf != nil {
		pool.PutBuffer(c.buf[:cap(c.buf)])
	}
	c.buf = newBuf
}

// release returns the backing buffer to the pool and empties the view.
// Called with c.mu held.
func (c *Conn) release() {
	if c.buf != nil {
		pool.PutBuffer(c.buf[:cap(c.buf)])
		c.buf = nil
	}
	c.pending.Store(0)
}

// Flush writes accumulated records with a single socket write.
func (c *Conn) Flush() error {
	if c.pending.Load() == 0 {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.buf) == 0 {
		return nil
	}
	if wd := c.wdNano.Load(); wd != 0 && time.Now().UnixNano() >= wd {
		c.release()
		return os.ErrDeadlineExceeded
	}
	c.lastBurst = min(len(c.buf), 65536)
	_, err := c.Conn.Write(c.buf)
	c.release()
	return err
}

// deadlineUnixNano converts a deadline to unixnano for atomic.Int64 storage
// (0 means no deadline). Timestamps at or before the Unix epoch (including
// pre-1678 dates where UnixNano wraps) clamp to 1 so they remain expired, and
// far-future timestamps (>2262) clamp to math.MaxInt64 so they never wrap
// negative and expire early.
func deadlineUnixNano(t time.Time) int64 {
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

// SetDeadline updates the tracked write deadline for Flush and forwards the
// full deadline to the underlying conn, so clearing deadlines via
// SetDeadline(time.Time{}) also clears wdNano.
func (c *Conn) SetDeadline(t time.Time) error {
	c.wdNano.Store(deadlineUnixNano(t))
	return c.Conn.SetDeadline(t)
}

// SetWriteDeadline records the deadline for Flush and forwards it so the
// kernel enforces it during the flush write itself.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.wdNano.Store(deadlineUnixNano(t))
	return c.Conn.SetWriteDeadline(t)
}

// Read flushes any pending records before blocking on the socket. Every
// "write then wait for peer" pattern — the TLS handshake waiting for
// ServerHello, KeyUpdate responses, keepalives — sends its writes through the
// coalescer and then reads; without this hook those records would sit
// buffered forever. Write-only streams are covered by the session's explicit
// flush after each framed write burst.
func (c *Conn) Read(p []byte) (int, error) {
	if c.Pending() != 0 {
		if err := c.Flush(); err != nil {
			return 0, err
		}
	}
	return c.Conn.Read(p)
}

// Pending returns the number of buffered bytes (diagnostics/tests).
// Lock-free so Read() avoids acquiring c.mu on the common unbuffered path.
func (c *Conn) Pending() int {
	return int(c.pending.Load())
}

// Close tears the connection down. The raw conn is closed FIRST, without
// taking mu: a flush can be blocked mid-write holding mu (a synchronous
// pipe in tests, or a full TCP send buffer when no caller deadline is
// armed), and closing the socket unblocks it and every waiter behind it.
// Pending bytes — at most a close_notify, since steady-state callers flush
// per burst — are dropped; that beats deadlocking the deadline escape
// hatches that call Close.
func (c *Conn) Close() error {
	// Pending bytes are dropped (see above). Close the socket first: a Flush
	// parked in Write holds c.mu and only returns once the conn is closed, so
	// taking the lock afterwards cannot deadlock. Releasing under it keeps the
	// buffer from going to the pool while a writer still holds it.
	err := c.Conn.Close()
	c.mu.Lock()
	c.closed = true
	c.release()
	c.mu.Unlock()
	return err
}

// CloseWrite flushes the coalesced records and then half-closes the underlying
// socket. net.Conn has no CloseWrite, so embedding it does not promote one: a
// caller that peels to this layer (Vision's direct mode, which writes its
// payload to exactly this conn, and dae's relay) would otherwise half-close
// nothing while the socket stays fully open. Flushing first matters here:
// everything written so far is still in c.buf, and a FIN that overtakes its
// own records would truncate them.
func (c *Conn) CloseWrite() error {
	if err := c.Flush(); err != nil {
		return err
	}
	return netproxy.ForwardCloseWrite(c.Conn)
}
