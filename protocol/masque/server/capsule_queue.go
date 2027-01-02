package server

import (
	"io"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/masque"
)

const (
	// capsuleQueueCapacity bounds how many outbound UDP datagrams may queue
	// per Capsule-mode flow before packets are dropped instead of stalling
	// upstream UDP reads.
	capsuleQueueCapacity = 256
	// capsuleBatchLimit caps how many queued datagrams are coalesced into a
	// single masque.WriteDatagramCapsules call.
	capsuleBatchLimit = 64
	// capsuleCloseGrace is how long Close waits for an in-flight Capsule write
	// batch to finish cleanly before forcing unblockWrite on a stalled client.
	capsuleCloseGrace = 50 * time.Millisecond
)

type queuedCapsule struct {
	raw  []byte
	data []byte
}

// capsuleWriteQueue decouples upstream UDP reads from RFC 9297 DATAGRAM
// Capsule writes, coalescing bursts of packets into pooled batched writes via
// masque.WriteDatagramCapsules.
type capsuleWriteQueue struct {
	w     io.Writer
	flush func() error
	onErr func()

	ch       chan queuedCapsule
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
		ch:     make(chan queuedCapsule, capsuleQueueCapacity),
		stop:   make(chan struct{}),
		exited: make(chan struct{}),
		failed: make(chan struct{}),
	}
	go q.run()
	return q
}

func (q *capsuleWriteQueue) run() {
	defer close(q.exited)

	var batch [capsuleBatchLimit]queuedCapsule
	var payloads [capsuleBatchLimit][]byte

	for {
		var first queuedCapsule
		select {
		case first = <-q.ch:
		case <-q.stop:
			q.drainRemaining()
			return
		}

		batch[0] = first
		payloads[0] = first.data
		n := 1
		for n < capsuleBatchLimit {
			select {
			case pkt := <-q.ch:
				batch[n] = pkt
				payloads[n] = pkt.data
				n++
			default:
				goto flushBatch
			}
		}

	flushBatch:
		err := masque.WriteDatagramCapsules(q.w, payloads[:n])
		if err == nil && q.flush != nil {
			err = q.flush()
		}
		for i := 0; i < n; i++ {
			pool.PutBuffer(batch[i].raw)
			batch[i] = queuedCapsule{}
			payloads[i] = nil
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
		case pkt := <-q.ch:
			pool.PutBuffer(pkt.raw)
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

// Enqueue copies payload into a pooled buffer and submits it without blocking
// the upstream UDP read loop. If the queue is full because the client is slow,
// the UDP datagram is dropped.
func (q *capsuleWriteQueue) Enqueue(payload []byte) error {
	if len(payload) == 0 {
		return nil
	}
	select {
	case <-q.failed:
		return q.err()
	case <-q.stop:
		return io.ErrClosedPipe
	default:
	}

	raw := pool.GetBuffer(len(payload))
	copy(raw[:len(payload)], payload)
	pkt := queuedCapsule{raw: raw, data: raw[:len(payload)]}

	select {
	case <-q.failed:
		pool.PutBuffer(raw)
		return q.err()
	case <-q.stop:
		pool.PutBuffer(raw)
		return io.ErrClosedPipe
	case q.ch <- pkt:
		return nil
	default:
		pool.PutBuffer(raw)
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
