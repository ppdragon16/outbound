package iout

import (
	"io"

	"github.com/daeuniverse/outbound/pool"
)

const (
	// minAdaptiveReadBufferSize is the reader's starting size: enough to
	// absorb a burst of small frames without a syscall per frame, cheap
	// enough that an idle session commits almost nothing.
	minAdaptiveReadBufferSize = 2 << 10
	// maxAdaptiveReadBufferSize caps the adaptive growth (see AdaptiveReader).
	maxAdaptiveReadBufferSize = 32 << 10
	// adaptiveShrinkHysteresis requires 4 consecutive under-half fills before
	// halving the buffer, preventing 16K<->32K TLS record thrashing.
	adaptiveShrinkHysteresis = 4
)

// AdaptiveReader is a buffered reader for hot single-reader loops (protocol
// session recv/send pump loops). It exists because bufio's
// buffer is fixed at construction and cannot grow, while the right size
// depends on the session's live burstiness: an idle control session is fine
// with 2KiB, a QUIC-video session absorbing multi-frame TCP segments wants
// as much as 32KiB.
//
// Growth and shrinkage mirror the relay loop's: whenever a fill consumed the
// entire buffer (i.e. the kernel had at least cap bytes ready - evidence the
// working set exceeds our capacity), the buffer doubles up to the cap; when a
// fill yields less than half the buffer (the session went quiet), it halves
// once per fill, down to the starting size. That keeps a session that was
// busy once from pinning a 32KiB buffer for its whole (possibly long) life.
//
// Like bufio, large reads that fit the caller's slice bypass the buffer
// with a single syscall straight into it (no copy, no growth signal).
//
// The session's recvLoop is the only reader of the session conn, so there
// is no concurrency to worry about.
type AdaptiveReader struct {
	conn io.Reader
	buf  []byte
	// start/end bracket the unconsumed span of buf left over from the last
	// fill (zero-width when empty).
	start, end   int
	lastFillFull bool
	shrinkStreak int
	pendingErr   error
}

// NewAdaptiveReader wraps r. Release must be called exactly once when the
// caller is done reading - the pooled buffer is only returned then.
func NewAdaptiveReader(r io.Reader) *AdaptiveReader {
	return &AdaptiveReader{conn: r, buf: pool.GetBuffer(minAdaptiveReadBufferSize)}
}

// release returns the buffer to the pool. Call exactly once when the reader
// is done - i.e. when recvLoop exits. The buffer is pooled rather than
// made because sessions churn (update-sub, reconnects) and recycled buffers
// let a new session skip the cold allocation; the lifetime discipline is
// simple because recvLoop is the only user.
// Release returns the pooled buffer. Call exactly once when the reader is
// done - i.e. when the owning loop exits. Reads after Release are invalid.
func (r *AdaptiveReader) Release() {
	if r.buf != nil {
		pool.PutBuffer(r.buf)
		r.buf = nil
	}
}

func (r *AdaptiveReader) Read(p []byte) (n int, err error) {
	// Serve from the leftover of the previous fill first.
	if r.start < r.end {
		n = copy(p, r.buf[r.start:r.end])
		r.start += n
		if r.start == r.end {
			r.start, r.end = 0, 0
			if r.pendingErr != nil {
				err = r.pendingErr
				r.pendingErr = nil
				return n, err
			}
		}
		return n, nil
	}
	if r.pendingErr != nil {
		err = r.pendingErr
		r.pendingErr = nil
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}

	// Large reads bypass the buffer: one syscall straight into the caller's
	// slice and no copy. Only clear lastFillFull on a short read so alternating
	// header + bulk-payload reads keep growing the buffer for the next header.
	if len(p) >= len(r.buf) {
		n, err = r.conn.Read(p)
		if n < len(r.buf) {
			r.lastFillFull = false
		}
		return n, err
	}

	// Grow only on evidence: the previous fill hit the buffer's exact
	// capacity, meaning at least that many bytes were waiting and we may
	// have left data in the kernel for a second syscall. The old buffer is
	// recycled back to the pool as part of the swap.
	if r.lastFillFull && len(r.buf) < maxAdaptiveReadBufferSize {
		newSize := min(len(r.buf)*2, maxAdaptiveReadBufferSize)
		pool.PutBuffer(r.buf)
		r.buf = pool.GetBuffer(newSize)
		r.shrinkStreak = 0
	}
	r.start, r.end = 0, 0
	n, err = r.conn.Read(r.buf)
	r.lastFillFull = n == len(r.buf)

	// Copy into caller's slice BEFORE any shrink so we only copy the unconsumed
	// tail (often 0 bytes) into the smaller buffer.
	copied := copy(p, r.buf[:n])
	rem := n - copied

	if !r.lastFillFull && len(r.buf) > minAdaptiveReadBufferSize && n < len(r.buf)>>1 {
		r.shrinkStreak++
		if r.shrinkStreak >= adaptiveShrinkHysteresis {
			r.shrinkStreak = 0
			newSize := len(r.buf) >> 1
			shrunk := pool.GetBuffer(newSize)
			if rem > 0 {
				copy(shrunk, r.buf[copied:n])
			}
			pool.PutBuffer(r.buf)
			r.buf = shrunk
			if rem > 0 {
				r.start, r.end = 0, rem
				if err != nil {
					r.pendingErr = err
					return copied, nil
				}
			}
			return copied, err
		}
	} else {
		r.shrinkStreak = 0
	}

	if rem > 0 {
		// Stash the bytes the caller had no room for; hold back any paired
		// error (such as io.EOF) until the stashed tail is drained so callers
		// do not stop early and drop the remaining bytes.
		r.start, r.end = copied, n
		if err != nil {
			r.pendingErr = err
			return copied, nil
		}
	}
	return copied, err
}
