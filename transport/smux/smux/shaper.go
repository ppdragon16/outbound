// MIT License
//
// Copyright (c) 2016-2017 xtaci
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package smux

import (
	"sync"
	"sync/atomic"

	"github.com/daeuniverse/outbound/pool"
)

// streamQueue is a FIFO queue for writeRequests belonging to a single stream.
// It maintains two sub-queues: one for CLSCTRL (priority) and one for CLSDATA.
// Within each class, requests naturally arrive in FIFO order (seq is
// monotonically increasing), so a full heap is unnecessary — two slices suffice.
type streamQueue struct {
	sid     uint32
	ctrl    []writeRequest
	ctrlOff int
	data    []writeRequest
	dataOff int
}

func compactQueue(s []writeRequest, off int) ([]writeRequest, int) {
	if off >= 64 && off*2 >= len(s) {
		n := copy(s, s[off:])
		clear(s[n:])
		return s[:n], 0
	}
	return s, off
}

func (q *streamQueue) push(req writeRequest) {
	if req.class == CLSCTRL {
		q.ctrl, q.ctrlOff = compactQueue(q.ctrl, q.ctrlOff)
		q.ctrl = append(q.ctrl, req)
	} else {
		q.data, q.dataOff = compactQueue(q.data, q.dataOff)
		q.data = append(q.data, req)
	}
}

func (q *streamQueue) pop() (writeRequest, bool) {
	if q.ctrlOff < len(q.ctrl) {
		req := q.ctrl[q.ctrlOff]
		q.ctrl[q.ctrlOff] = writeRequest{}
		q.ctrlOff++
		if q.ctrlOff == len(q.ctrl) {
			q.ctrl = q.ctrl[:0]
			q.ctrlOff = 0
		}
		return req, true
	}
	if q.dataOff < len(q.data) {
		req := q.data[q.dataOff]
		q.data[q.dataOff] = writeRequest{}
		q.dataOff++
		if q.dataOff == len(q.data) {
			q.data = q.data[:0]
			q.dataOff = 0
		}
		return req, true
	}
	return writeRequest{}, false
}

func (q *streamQueue) empty() bool {
	return q.ctrlOff >= len(q.ctrl) && q.dataOff >= len(q.data)
}

// reset reuses the backing arrays of the queue after it has been fully drained.
func (q *streamQueue) reset() {
	q.ctrl = q.ctrl[:0]
	q.ctrlOff = 0
	q.data = q.data[:0]
	q.dataOff = 0
}

// streamQueuePool reduces allocations of streamQueue objects.
var streamQueuePool = sync.Pool{
	New: func() any {
		return &streamQueue{
			ctrl: make([]writeRequest, 0, 2),
			data: make([]writeRequest, 0, 16),
		}
	},
}

// shaperQueue manages multiple streams of writeRequests using a round-robin
// scheduling algorithm. Producers push directly into it (eliminating the
// intermediate shaperLoop goroutine), with a 1-slot fast path when idle.
type shaperQueue struct {
	count   int64 // atomic counter for fast Len() and IsEmpty()
	streams map[uint32]*streamQueue
	rr      []*streamQueue // round-robin order of active queues; nil = drained (tombstone)
	rrPos   int            // next index to pop
	fastReq writeRequest
	hasFast bool
	closed  bool
	spaceCh chan struct{} // closed and replaced when queue drops below maxLen
	mu      sync.Mutex
}

func NewShaperQueue() *shaperQueue {
	return &shaperQueue{
		streams: make(map[uint32]*streamQueue),
	}
}

func (sq *shaperQueue) pushLocked(req writeRequest) {
	sid := req.frame.sid
	q, ok := sq.streams[sid]
	if !ok {
		q = streamQueuePool.Get().(*streamQueue)
		q.reset()
		q.sid = sid
		sq.streams[sid] = q
		sq.rr = append(sq.rr, q)
	}
	q.push(req)
}

func (sq *shaperQueue) popLocked() (writeRequest, bool) {
	if len(sq.rr) > 2*len(sq.streams)+16 {
		sq.compact()
	}
	n := len(sq.rr)
	if n == 0 {
		return writeRequest{}, false
	}
	for i := 0; i < n; i++ {
		idx := (sq.rrPos + i) % n
		q := sq.rr[idx]
		if q == nil {
			continue
		}
		req, _ := q.pop()
		sq.rrPos = (idx + 1) % n
		if q.empty() {
			delete(sq.streams, q.sid)
			sq.rr[idx] = nil // tombstone
			if cap(q.data) <= 256 && cap(q.ctrl) <= 64 {
				q.reset()
				streamQueuePool.Put(q)
			}
		}
		return req, true
	}
	return writeRequest{}, false
}

// Push adds a writeRequest to the shaperQueue unconditionally.
func (sq *shaperQueue) Push(req writeRequest) {
	sq.mu.Lock()
	if sq.hasFast {
		sq.pushLocked(sq.fastReq)
		sq.fastReq = writeRequest{}
		sq.hasFast = false
	}
	sq.pushLocked(req)
	atomic.AddInt64(&sq.count, 1)
	sq.mu.Unlock()
}

// TryPush attempts to enqueue req if the queue has fewer than maxLen items.
// When full and not closed, it returns a channel that closes as soon as space
// opens up or the queue closes.
func (sq *shaperQueue) TryPush(req writeRequest, maxLen int) (pushed, closed bool, waitCh <-chan struct{}) {
	sq.mu.Lock()
	if sq.closed {
		sq.mu.Unlock()
		return false, true, nil
	}
	cur := atomic.LoadInt64(&sq.count)
	if cur >= int64(maxLen) {
		if sq.spaceCh == nil {
			sq.spaceCh = make(chan struct{})
		}
		ch := sq.spaceCh
		sq.mu.Unlock()
		return false, false, ch
	}
	if cur == 0 && !sq.hasFast && len(sq.streams) == 0 {
		sq.fastReq = req
		sq.hasFast = true
		atomic.StoreInt64(&sq.count, 1)
		sq.mu.Unlock()
		return true, false, nil
	}
	if sq.hasFast {
		sq.pushLocked(sq.fastReq)
		sq.fastReq = writeRequest{}
		sq.hasFast = false
	}
	sq.pushLocked(req)
	atomic.StoreInt64(&sq.count, cur+1)
	sq.mu.Unlock()
	return true, false, nil
}

// Pop uses Round Robin to pop writeRequests from the shaperQueue.
func (sq *shaperQueue) Pop() (req writeRequest, ok bool) {
	sq.mu.Lock()
	defer sq.mu.Unlock()

	if atomic.LoadInt64(&sq.count) == 0 {
		return writeRequest{}, false
	}
	if sq.hasFast {
		req = sq.fastReq
		sq.fastReq = writeRequest{}
		sq.hasFast = false
		atomic.AddInt64(&sq.count, -1)
		sq.wakeWaitersLocked()
		return req, true
	}
	req, ok = sq.popLocked()
	if ok {
		atomic.AddInt64(&sq.count, -1)
		sq.wakeWaitersLocked()
	}
	return req, ok
}

// PopBatch pops up to maxFrames / maxBytes of queued writeRequests under a
// single lock acquisition, respecting the 64 KiB pool-class cap via carry.
func (sq *shaperQueue) PopBatch(dst []writeRequest, maxFrames, maxBytes int, carry *writeRequest, hasCarry *bool) ([]writeRequest, int) {
	total := 0
	if *hasCarry {
		dst = append(dst, *carry)
		total += headerSize + len(carry.frame.data)
		*carry = writeRequest{}
		*hasCarry = false
	}
	if len(dst) >= maxFrames || total >= maxBytes {
		return dst, total
	}
	sq.mu.Lock()
	defer sq.mu.Unlock()

	rem := atomic.LoadInt64(&sq.count)
	popped := int64(0)
	for rem > 0 && len(dst) < maxFrames && total < maxBytes {
		var req writeRequest
		var ok bool
		if sq.hasFast {
			req = sq.fastReq
			sq.fastReq = writeRequest{}
			sq.hasFast = false
			ok = true
		} else {
			req, ok = sq.popLocked()
		}
		if !ok {
			break
		}
		rem--
		popped++
		frameLen := headerSize + len(req.frame.data)
		if len(dst) > 0 && total+frameLen > 65536 {
			*carry = req
			*hasCarry = true
			break
		}
		dst = append(dst, req)
		total += frameLen
	}
	if popped > 0 {
		atomic.StoreInt64(&sq.count, rem)
		sq.wakeWaitersLocked()
	}
	return dst, total
}

// CloseAndDrain marks the queue closed, wakes any blocked writers, and returns
// every queued ownedBuf to the pool.
func (sq *shaperQueue) CloseAndDrain() {
	sq.mu.Lock()
	sq.closed = true
	if sq.hasFast {
		if sq.fastReq.ownedBuf != nil {
			pool.PutBuffer(sq.fastReq.ownedBuf)
		}
		sq.fastReq = writeRequest{}
		sq.hasFast = false
	}
	for sid, q := range sq.streams {
		for {
			req, ok := q.pop()
			if !ok {
				break
			}
			if req.ownedBuf != nil {
				pool.PutBuffer(req.ownedBuf)
			}
		}
		delete(sq.streams, sid)
		if cap(q.data) <= 256 && cap(q.ctrl) <= 64 {
			q.reset()
			streamQueuePool.Put(q)
		}
	}
	clear(sq.rr)
	sq.rr = sq.rr[:0]
	sq.rrPos = 0
	atomic.StoreInt64(&sq.count, 0)
	sq.wakeWaitersLocked()
	sq.mu.Unlock()
}

func (sq *shaperQueue) wakeWaitersLocked() {
	if sq.spaceCh != nil {
		close(sq.spaceCh)
		sq.spaceCh = nil
	}
}

// compact drops tombstoned entries and resets the round-robin cursor.
func (sq *shaperQueue) compact() {
	j := 0
	for _, q := range sq.rr {
		if q != nil {
			sq.rr[j] = q
			j++
		}
	}
	clear(sq.rr[j:])
	sq.rr = sq.rr[:j]
	sq.rrPos = 0
}

// IsEmpty checks if the shaperQueue is empty.
func (sq *shaperQueue) IsEmpty() bool {
	return atomic.LoadInt64(&sq.count) == 0
}

// Len returns the total number of writeRequests in the shaperQueue.
func (sq *shaperQueue) Len() int {
	return int(atomic.LoadInt64(&sq.count))
}
