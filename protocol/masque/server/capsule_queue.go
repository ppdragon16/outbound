package server

import (
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/masque"
)

const (
	// capsuleQueueCapacity bounds how many outbound UDP datagrams may queue
	// per Capsule-mode flow before packets are dropped instead of stalling
	// upstream UDP reads.
	capsuleQueueCapacity = 256
	// capsuleBatchLimit caps how many queued datagrams are coalesced into a
	// single write batch.
	capsuleBatchLimit = 64
	// capsuleCloseGrace is how long Close waits for an in-flight Capsule write
	// batch to finish cleanly before forcing unblockWrite on a stalled client.
	capsuleCloseGrace = 50 * time.Millisecond
)

// capsuleWriteQueue decouples upstream UDP reads from RFC 9297 DATAGRAM
// Capsule writes, pre-encoding each frame once in Enqueue and coalescing bursts
// into pooled batched writes.
type capsuleWriteQueue struct {
	w     io.Writer
	flush func() error
	onErr func()

	ch       chan []byte
	stop     chan struct{}
	stopOnce sync.Once
	exited   chan struct{}
	failed   chan struct{}

	errMu    sync.Mutex
	writeErr error
}

func newCapsuleWriteQueue(w io.Writer, flush func() error, onErr func()) *capsuleWriteQueue {
	q := &capsuleWriteQueue{
		w:      w,
		flush:  flush,
		onErr:  onErr,
		ch:     make(chan []byte, capsuleQueueCapacity),
		stop:   make(chan struct{}),
		exited: make(chan struct{}),
		failed: make(chan struct{}),
	}
	go q.run()
	return q
}

func (q *capsuleWriteQueue) writeBatch(frames [][]byte) error {
	if len(frames) == 1 {
		_, err := iout.WriteFull(q.w, frames[0])
		return err
	}
	for i := 0; i < len(frames); {
		chunkLen := len(frames[i])
		j := i + 1
		for j < len(frames) && chunkLen+len(frames[j]) <= masque.MaxCapsuleBatchSize {
			chunkLen += len(frames[j])
			j++
		}
		var err error
		if j == i+1 {
			_, err = iout.WriteFull(q.w, frames[i])
		} else {
			merged := pool.GetBuffer(chunkLen)
			out := merged[:0]
			for k := i; k < j; k++ {
				out = append(out, frames[k]...)
			}
			_, err = iout.WriteFull(q.w, out)
			pool.PutBuffer(merged)
		}
		if err != nil {
			return err
		}
		i = j
	}
	return nil
}

func (q *capsuleWriteQueue) run() {
	defer close(q.exited)

	var batch [capsuleBatchLimit][]byte

	for {
		select {
		case <-q.stop:
			q.drainRemaining()
			return
		default:
		}
		var first []byte
		select {
		case first = <-q.ch:
		case <-q.stop:
			q.drainRemaining()
			return
		}

		batch[0] = first
		n := 1
		for n < capsuleBatchLimit {
			select {
			case frame := <-q.ch:
				batch[n] = frame
				n++
			default:
				goto flushBatch
			}
		}

	flushBatch:
		err := q.writeBatch(batch[:n])
		if err == nil && q.flush != nil {
			err = q.flush()
		}
		for i := 0; i < n; i++ {
			pool.PutBuffer(batch[i])
			batch[i] = nil
		}
		if err != nil {
			q.errMu.Lock()
			q.writeErr = err
			q.errMu.Unlock()
			close(q.failed)
			if q.onErr != nil {
				q.onErr()
			}
			q.drainRemaining()
			return
		}
	}
}

func (q *capsuleWriteQueue) drainRemaining() {
	for {
		select {
		case frame := <-q.ch:
			pool.PutBuffer(frame)
		default:
			return
		}
	}
}

func (q *capsuleWriteQueue) err() error {
	q.errMu.Lock()
	err := q.writeErr
	q.errMu.Unlock()
	if err == nil {
		return io.ErrClosedPipe
	}
	return err
}

// Enqueue pre-encodes payload into a pooled buffer and submits it without
// blocking the upstream UDP read loop. If the queue is full because the client
// is slow, the UDP datagram is dropped without touching the pool.
func (q *capsuleWriteQueue) Enqueue(payload []byte) error {
	if len(payload) == 0 {
		return nil
	}
	if len(payload) > masque.MaxUDPPayloadSize {
		return fmt.Errorf("masque: capsule payload exceeds %d bytes: %w", masque.MaxUDPPayloadSize, io.ErrShortBuffer)
	}
	select {
	case <-q.failed:
		return q.err()
	case <-q.stop:
		return io.ErrClosedPipe
	default:
	}
	if len(q.ch) == cap(q.ch) {
		return nil
	}

	raw := pool.GetBuffer(masque.CapsuleEncodedLen(len(payload)))
	frame := masque.AppendDatagramCapsule(raw[:0], payload)

	select {
	case <-q.failed:
		pool.PutBuffer(frame)
		return q.err()
	case <-q.stop:
		pool.PutBuffer(frame)
		return io.ErrClosedPipe
	case q.ch <- frame:
		return nil
	default:
		pool.PutBuffer(frame)
		return nil
	}
}

// Close stops the writer goroutine and waits for it to exit, returning any
// queued buffers to the pool. If unblockWrite is non-nil and the writer does
// not finish within capsuleCloseGrace, unblockWrite is called to interrupt a
// stalled client write.
func (q *capsuleWriteQueue) Close(unblockWrite func()) {
	q.stopOnce.Do(func() {
		close(q.stop)
	})
	if unblockWrite != nil {
		select {
		case <-q.exited:
		default:
			timer := time.NewTimer(capsuleCloseGrace)
			select {
			case <-q.exited:
				timer.Stop()
			case <-timer.C:
				unblockWrite()
				<-q.exited
			}
		}
	} else {
		<-q.exited
	}
	q.drainRemaining()
}
