package smux

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
)

const (
	h2MuxIdleTimeout  = 30 * time.Second
	h2MuxMaxFrameSize = 32 * 1024
)

var (
	h2ZeroTCPAddr = &net.TCPAddr{}
	errH2Timeout  = h2TimeoutError{}
	h2ConnectURL  = &url.URL{Scheme: "https", Host: "localhost"}
	h2EmptyHeader = http.Header{}
)

type h2TimeoutError struct{}

func (h2TimeoutError) Error() string   { return "h2mux: i/o timeout" }
func (h2TimeoutError) Timeout() bool   { return true }
func (h2TimeoutError) Temporary() bool { return true }

type h2MuxClientSession struct {
	transport     *http2.Transport
	clientConn    atomic.Pointer[http2.ClientConn]
	markedDead    atomic.Bool
	activeStreams atomic.Int32

	onIdleMu sync.Mutex
	onIdle   func()

	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

func newH2MuxClient(conn net.Conn) (*h2MuxClientSession, error) {
	s := &h2MuxClientSession{
		transport: &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
				return conn, nil
			},
			ReadIdleTimeout:            h2MuxIdleTimeout,
			MaxReadFrameSize:           h2MuxMaxFrameSize,
			StrictMaxConcurrentStreams: true,
		},
	}
	s.transport.ConnPool = s
	cc, err := s.transport.NewClientConn(conn)
	if err != nil {
		return nil, err
	}
	s.clientConn.Store(cc)
	if s.markedDead.Load() && s.activeStreams.Load() == 0 {
		_ = s.Close()
	}
	return s, nil
}

func (s *h2MuxClientSession) GetClientConn(req *http.Request, addr string) (*http2.ClientConn, error) {
	cc := s.clientConn.Load()
	if cc == nil || s.IsClosed() {
		return nil, net.ErrClosed
	}
	return cc, nil
}

func (s *h2MuxClientSession) MarkDead(conn *http2.ClientConn) {
	// Mark dead without force-closing active streams so graceful GOAWAY
	// allows in-flight streams to finish.
	s.markedDead.Store(true)
	if s.activeStreams.Load() == 0 {
		if cc := s.clientConn.Load(); cc != nil {
			_ = s.Close()
		}
	}
}

func (s *h2MuxClientSession) SetOnIdle(fn func()) {
	s.onIdleMu.Lock()
	s.onIdle = fn
	s.onIdleMu.Unlock()
}

func (s *h2MuxClientSession) notifyStreamClosed() {
	if s.activeStreams.Add(-1) == 0 && !s.closed.Load() {
		if s.markedDead.Load() {
			_ = s.Close()
			return
		}
		s.onIdleMu.Lock()
		fn := s.onIdle
		s.onIdleMu.Unlock()
		if fn != nil {
			fn()
		}
	}
}

func (s *h2MuxClientSession) OpenStream() (net.Conn, error) {
	cc := s.clientConn.Load()
	if cc == nil || s.IsClosed() {
		return nil, net.ErrClosed
	}
	pipeReader, pipeWriter := io.Pipe()
	reqCtx, reqCancel := context.WithCancel(context.Background())
	r := http.Request{
		Method: http.MethodConnect,
		Body:   pipeReader,
		Header: h2EmptyHeader,
		URL:    h2ConnectURL,
	}
	req := r.WithContext(reqCtx)

	s.activeStreams.Add(1)
	if s.IsClosed() {
		pipeReader.Close()
		pipeWriter.Close()
		reqCancel()
		s.notifyStreamClosed()
		return nil, net.ErrClosed
	}
	sc := &h2StreamConn{
		session: s,
		writer:  pipeWriter,
		cancel:  reqCancel,
		ready:   make(chan struct{}),
	}

	// Call cc.RoundTrip directly (avoiding http2.Transport pool retry backoff)
	// and do not attach an unconditional open timeout: sing-box h2mux servers
	// buffer WriteHeader(200) until the target's first reply byte.
	go func() {
		resp, err := cc.RoundTrip(req)
		if err != nil {
			reqCancel()
			_ = pipeReader.CloseWithError(err)
			sc.setup(nil, err)
			return
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			statusErr := fmt.Errorf("h2mux: unexpected status %d %s", resp.StatusCode, resp.Status)
			reqCancel()
			_ = pipeReader.CloseWithError(statusErr)
			sc.setup(nil, statusErr)
			return
		}
		sc.setup(resp.Body, nil)
	}()
	return sc, nil
}

func (s *h2MuxClientSession) NumStreams() int {
	return int(s.activeStreams.Load())
}

func (s *h2MuxClientSession) IsClosed() bool {
	if s.closed.Load() || s.markedDead.Load() {
		return true
	}
	cc := s.clientConn.Load()
	if cc == nil {
		return true
	}
	state := cc.State()
	return state.Closed || state.Closing
}

func (s *h2MuxClientSession) IsStreamIDFull() bool {
	return s.IsClosed()
}

func (s *h2MuxClientSession) CanAcceptStream() bool {
	cc := s.clientConn.Load()
	if cc == nil || s.IsClosed() {
		return false
	}
	return cc.CanTakeNewRequest()
}

func (s *h2MuxClientSession) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if cc := s.clientConn.Load(); cc != nil {
			s.closeErr = cc.Close()
		}
	})
	return s.closeErr
}

type h2StreamConn struct {
	session *h2MuxClientSession
	writer  *io.PipeWriter
	cancel  context.CancelFunc

	ready     chan struct{}
	setupOnce sync.Once
	reader    io.ReadCloser
	readErr   error

	deadlineMu       sync.Mutex
	readTimer        *time.Timer
	deadlineTimer    *time.Timer
	readDeadline     time.Time
	writeDeadline    time.Time
	readExceeded     atomic.Bool
	writeExceeded    atomic.Bool
	deadlineExceeded atomic.Bool
	aborting         bool

	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

func (c *h2StreamConn) setup(rc io.ReadCloser, err error) {
	won := false
	c.setupOnce.Do(func() {
		won = true
		c.reader = rc
		c.readErr = err
		close(c.ready)
	})
	if !won && rc != nil {
		_ = rc.Close()
	}
}

func (c *h2StreamConn) Read(p []byte) (int, error) {
	if c.readExceeded.Load() {
		return 0, errH2Timeout
	}
	<-c.ready
	if c.reader == nil {
		if c.readExceeded.Load() {
			return 0, errH2Timeout
		}
		return 0, c.readErr
	}
	n, err := c.reader.Read(p)
	if err != nil && c.readExceeded.Load() {
		return n, errH2Timeout
	}
	return n, err
}

func (c *h2StreamConn) Write(p []byte) (int, error) {
	if c.writeExceeded.Load() {
		return 0, errH2Timeout
	}
	n, err := c.writer.Write(p)
	if err != nil {
		if c.writeExceeded.Load() {
			return n, errH2Timeout
		}
		// Surface RoundTrip errors (e.g., non-200 HTTP status) instead of bare ErrClosedPipe.
		select {
		case <-c.ready:
			if c.readErr != nil {
				return n, c.readErr
			}
		default:
		}
	}
	return n, err
}

func (c *h2StreamConn) CloseWrite() error {
	return c.writer.Close()
}

func (c *h2StreamConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.deadlineMu.Lock()
		if c.deadlineTimer != nil {
			c.deadlineTimer.Stop()
		}
		c.deadlineMu.Unlock()

		var err1, err2 error
		if c.deadlineExceeded.Load() {
			// On timeout teardown, abort the request first so Close never stalls.
			c.cancel()
			err1 = c.writer.Close()
			c.setup(nil, errH2Timeout)
			if c.reader != nil {
				err2 = c.reader.Close()
			}
		} else {
			// On normal close, send END_STREAM before canceling the request context.
			err1 = c.writer.Close()
			c.cancel()
			c.setup(nil, net.ErrClosed)
			if c.reader != nil {
				err2 = c.reader.Close()
			}
		}
		if err1 != nil {
			c.closeErr = err1
		} else {
			c.closeErr = err2
		}
		c.session.notifyStreamClosed()
	})
	return c.closeErr
}

func (c *h2StreamConn) LocalAddr() net.Addr  { return h2ZeroTCPAddr }
func (c *h2StreamConn) RemoteAddr() net.Addr { return h2ZeroTCPAddr }

func (c *h2StreamConn) SetDeadline(t time.Time) error {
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

func (c *h2StreamConn) SetReadDeadline(t time.Time) error {
	return c.setDirDeadline(t, true)
}

func (c *h2StreamConn) SetWriteDeadline(t time.Time) error {
	return c.setDirDeadline(t, false)
}

func (c *h2StreamConn) setDirDeadline(t time.Time, isRead bool) error {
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

func (c *h2StreamConn) rearmDeadlineLocked() bool {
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

func (c *h2StreamConn) onDeadlineTimer() {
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
