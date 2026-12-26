// Copyright 2010 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package protocol

import (
	"sync"
	"sync/atomic"
	"time"
)

// Deadline is an abstraction for handling timeouts.
type Deadline struct {
	mu         sync.Mutex // Guards timer, timerArmed, closed, and channel replacement
	timer      *time.Timer
	timerArmed bool // true iff timer is running and will close currentLocked()
	closed     bool
	cancel     atomic.Pointer[chan struct{}]
	initCh     chan struct{} // Immutable initial channel created by MakeDeadline
}

func MakeDeadline() Deadline {
	return Deadline{initCh: make(chan struct{})}
}

// Set sets the point in time when the deadline will time out.
// A timeout event is signaled by closing the channel returned by waiter.
// Once a timeout has occurred, the deadline can be refreshed by specifying a
// t value in the future.
//
// A zero value for t prevents timeout.
func (d *Deadline) Set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}

	cur := d.currentLocked()
	if d.timerArmed {
		if !d.timer.Stop() {
			<-cur // Wait for the timer callback to finish and close cur
			d.timer = nil
		}
		d.timerArmed = false
	}

	// Time is zero, then there is no deadline.
	closed := isClosedChan(cur)
	if t.IsZero() {
		if closed {
			d.timer = nil
			ch := make(chan struct{})
			d.cancel.Store(&ch)
		}
		return
	}

	// Time in the future, setup a timer to cancel in the future.
	if dur := time.Until(t); dur > 0 {
		if closed {
			d.timer = nil
			ch := make(chan struct{})
			d.cancel.Store(&ch)
			cur = ch
		}
		if d.timer != nil {
			d.timer.Reset(dur)
		} else {
			target := cur
			d.timer = time.AfterFunc(dur, func() {
				close(target)
			})
		}
		d.timerArmed = true
		return
	}

	// Time in the past, so close immediately.
	d.timer = nil
	if !closed {
		close(cur)
	}
}

// Close stops any active timer and prevents future Set calls from arming a new
// timer after the owning connection has closed.
func (d *Deadline) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	if d.timerArmed {
		cur := d.currentLocked()
		if !d.timer.Stop() {
			<-cur
		}
		d.timerArmed = false
	}
	d.timer = nil
}

func (d *Deadline) currentLocked() chan struct{} {
	if p := d.cancel.Load(); p != nil {
		return *p
	}
	if d.initCh != nil {
		return d.initCh
	}
	ch := make(chan struct{})
	d.cancel.Store(&ch)
	return ch
}

// Wait returns a channel that is closed when the deadline is exceeded.
// Lock-free on the hot path via atomic.Pointer. Safe on zero-value Deadline.
func (d *Deadline) Wait() chan struct{} {
	if p := d.cancel.Load(); p != nil {
		return *p
	}
	if d.initCh != nil {
		return d.initCh
	}
	d.mu.Lock()
	ch := d.currentLocked()
	d.mu.Unlock()
	return ch
}

func isClosedChan(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}
