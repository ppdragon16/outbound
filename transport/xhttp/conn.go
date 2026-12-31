package xhttp

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

var (
	zeroTCPAddr       = &net.TCPAddr{}
	errTimeout  error = timeoutError{}
)

// WaitReadCloser blocks Read until the underlying ReadCloser is provided via
// Set, or until CloseWithError / Close is called. If Close wins the race, any
// ReadCloser later passed to Set is closed immediately.
type WaitReadCloser struct {
	wait chan struct{}
	once sync.Once
	rc   io.ReadCloser
	err  error
}

func NewWaitReadCloser() *WaitReadCloser {
	return &WaitReadCloser{wait: make(chan struct{})}
}

func (w *WaitReadCloser) Set(rc io.ReadCloser) {
	w.setup(rc, nil)
}

func (w *WaitReadCloser) CloseWithError(err error) {
	if err == nil {
		err = io.EOF
	}
	w.setup(nil, err)
}

func (w *WaitReadCloser) setup(rc io.ReadCloser, err error) {
	won := false
	w.once.Do(func() {
		won = true
		w.rc = rc
		w.err = err
		close(w.wait)
	})
	if !won && rc != nil {
		_ = rc.Close()
	}
}

func (w *WaitReadCloser) Read(b []byte) (int, error) {
	<-w.wait
	if w.rc == nil {
		return 0, w.err
	}
	return w.rc.Read(b)
}

func (w *WaitReadCloser) Close() error {
	w.setup(nil, net.ErrClosed)
	<-w.wait
	if w.rc != nil {
		return w.rc.Close()
	}
	return nil
}

// Conn adapts an XHTTP uplink writer and downlink reader to net.Conn.
type Conn struct {
	writer  io.WriteCloser
	reader  io.ReadCloser
	onClose func()

	addrMu     sync.RWMutex
	localAddr  net.Addr
	remoteAddr net.Addr

	deadlineMu       sync.Mutex
	readDeadline     time.Time
	writeDeadline    time.Time
	deadlineTimer    *time.Timer
	readExceeded     atomic.Bool
	writeExceeded    atomic.Bool
	deadlineExceeded atomic.Bool
	aborting         bool
	closed           atomic.Bool

	closeOnce sync.Once
	closeErr  error
}

func (c *Conn) setAddrs(local, remote net.Addr) {
	c.addrMu.Lock()
	if local != nil {
		c.localAddr = local
	}
	if remote != nil {
		c.remoteAddr = remote
	}
	c.addrMu.Unlock()
}

func (c *Conn) LocalAddr() net.Addr {
	c.addrMu.RLock()
	a := c.localAddr
	c.addrMu.RUnlock()
	if a == nil {
		return zeroTCPAddr
	}
	return a
}

func (c *Conn) RemoteAddr() net.Addr {
	c.addrMu.RLock()
	a := c.remoteAddr
	c.addrMu.RUnlock()
	if a == nil {
		return zeroTCPAddr
	}
	return a
}

func (c *Conn) Read(b []byte) (int, error) {
	if c.readExceeded.Load() {
		return 0, errTimeout
	}
	n, err := c.reader.Read(b)
	if err != nil && c.readExceeded.Load() {
		return n, errTimeout
	}
	return n, err
}

func (c *Conn) Write(b []byte) (int, error) {
	if c.writeExceeded.Load() {
		return 0, errTimeout
	}
	n, err := c.writer.Write(b)
	if err != nil && c.writeExceeded.Load() {
		return n, errTimeout
	}
	return n, err
}

func (c *Conn) CloseWrite() error {
	if c.writer == nil {
		return nil
	}
	return c.writer.Close()
}

func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.deadlineMu.Lock()
		if c.deadlineTimer != nil {
			c.deadlineTimer.Stop()
		}
		c.deadlineMu.Unlock()

		var err1, err2 error
		if c.deadlineExceeded.Load() {
			// On timeout teardown, abort reader and context first so we do not
			// stall on a pending PacketUpWriter flush.
			if c.reader != nil {
				err2 = c.reader.Close()
			}
			if c.onClose != nil {
				c.onClose()
			}
			if c.writer != nil {
				err1 = c.writer.Close()
			}
		} else {
			if c.writer != nil {
				err1 = c.writer.Close()
			}
			if c.reader != nil {
				err2 = c.reader.Close()
			}
			if c.onClose != nil {
				c.onClose()
			}
		}
		if err1 != nil {
			c.closeErr = err1
		} else {
			c.closeErr = err2
		}
	})
	return c.closeErr
}

func (c *Conn) SetDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	if c.closed.Load() || c.aborting {
		c.deadlineMu.Unlock()
		return nil
	}
	c.readDeadline = t
	c.writeDeadline = t
	abort := c.rearmDeadlineLocked()
	c.deadlineMu.Unlock()
	if abort {
		go func() { _ = c.Close() }()
	}
	return nil
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.setDirDeadline(t, true)
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	return c.setDirDeadline(t, false)
}

func (c *Conn) setDirDeadline(t time.Time, isRead bool) error {
	c.deadlineMu.Lock()
	if c.closed.Load() || c.aborting {
		c.deadlineMu.Unlock()
		return nil
	}
	if isRead {
		c.readDeadline = t
	} else {
		c.writeDeadline = t
	}
	abort := c.rearmDeadlineLocked()
	c.deadlineMu.Unlock()
	if abort {
		go func() { _ = c.Close() }()
	}
	return nil
}

func (c *Conn) rearmDeadlineLocked() bool {
	now := time.Now()
	readExpired := !c.readDeadline.IsZero() && !c.readDeadline.After(now)
	writeExpired := !c.writeDeadline.IsZero() && !c.writeDeadline.After(now)
	if readExpired || writeExpired {
		if c.deadlineTimer != nil {
			c.deadlineTimer.Stop()
		}
		c.readExceeded.Store(readExpired)
		c.writeExceeded.Store(writeExpired)
		c.deadlineExceeded.Store(true)
		c.aborting = true
		return true
	}
	c.readExceeded.Store(false)
	c.writeExceeded.Store(false)
	c.deadlineExceeded.Store(false)

	var earliest time.Time
	if !c.readDeadline.IsZero() {
		earliest = c.readDeadline
	}
	if !c.writeDeadline.IsZero() && (earliest.IsZero() || c.writeDeadline.Before(earliest)) {
		earliest = c.writeDeadline
	}
	if earliest.IsZero() {
		if c.deadlineTimer != nil {
			c.deadlineTimer.Stop()
		}
		return false
	}
	d := earliest.Sub(now)
	if c.deadlineTimer == nil {
		c.deadlineTimer = time.AfterFunc(d, c.onDeadlineTimer)
	} else {
		c.deadlineTimer.Reset(d)
	}
	return false
}

func (c *Conn) onDeadlineTimer() {
	c.deadlineMu.Lock()
	if c.closed.Load() || c.aborting {
		c.deadlineMu.Unlock()
		return
	}
	now := time.Now()
	fireRead := !c.readDeadline.IsZero() && !c.readDeadline.After(now)
	fireWrite := !c.writeDeadline.IsZero() && !c.writeDeadline.After(now)
	if !fireRead && !fireWrite {
		var earliest time.Time
		if !c.readDeadline.IsZero() {
			earliest = c.readDeadline
		}
		if !c.writeDeadline.IsZero() && (earliest.IsZero() || c.writeDeadline.Before(earliest)) {
			earliest = c.writeDeadline
		}
		if !earliest.IsZero() && c.deadlineTimer != nil {
			c.deadlineTimer.Reset(earliest.Sub(now))
		}
		c.deadlineMu.Unlock()
		return
	}
	c.readExceeded.Store(fireRead)
	c.writeExceeded.Store(fireWrite)
	c.deadlineExceeded.Store(true)
	c.aborting = true
	c.deadlineMu.Unlock()
	_ = c.Close()
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }
