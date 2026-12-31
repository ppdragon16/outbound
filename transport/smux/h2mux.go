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
	h2MuxOpenTimeout  = 5 * time.Second
	h2MuxMaxFrameSize = 32 * 1024
)

var (
	h2ZeroTCPAddr = &net.TCPAddr{}
	errH2Timeout  = h2TimeoutError{}
)

type h2TimeoutError struct{}

func (h2TimeoutError) Error() string   { return "h2mux: i/o timeout" }
func (h2TimeoutError) Timeout() bool   { return true }
func (h2TimeoutError) Temporary() bool { return true }

type h2MuxClientSession struct {
	transport     *http2.Transport
	clientConn    *http2.ClientConn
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
			ReadIdleTimeout:  h2MuxIdleTimeout,
			MaxReadFrameSize: h2MuxMaxFrameSize,
		},
	}
	s.transport.ConnPool = s
	cc, err := s.transport.NewClientConn(conn)
	if err != nil {
		return nil, err
	}
	s.clientConn = cc
	return s, nil
}

func (s *h2MuxClientSession) GetClientConn(req *http.Request, addr string) (*http2.ClientConn, error) {
	return s.clientConn, nil
}

func (s *h2MuxClientSession) MarkDead(conn *http2.ClientConn) {
	_ = s.Close()
}

func (s *h2MuxClientSession) SetOnIdle(fn func()) {
	s.onIdleMu.Lock()
	s.onIdle = fn
	s.onIdleMu.Unlock()
}

func (s *h2MuxClientSession) notifyStreamClosed() {
	if s.activeStreams.Add(-1) == 0 && !s.closed.Load() {
		s.onIdleMu.Lock()
		fn := s.onIdle
		s.onIdleMu.Unlock()
		if fn != nil {
			fn()
		}
	}
}

func (s *h2MuxClientSession) OpenStream() (net.Conn, error) {
	if s.IsClosed() {
		return nil, net.ErrClosed
	}
	pipeReader, pipeWriter := io.Pipe()
	reqCtx, reqCancel := context.WithCancel(context.Background())
	req := &http.Request{
		Method: http.MethodConnect,
		Body:   pipeReader,
		Header: make(http.Header),
		URL:    &url.URL{Scheme: "https", Host: "localhost"},
	}
	req = req.WithContext(reqCtx)

	s.activeStreams.Add(1)
	sc := &h2StreamConn{
		session: s,
		writer:  pipeWriter,
		cancel:  reqCancel,
		ready:   make(chan struct{}),
	}

	openTimer := time.AfterFunc(h2MuxOpenTimeout, reqCancel)
	go func() {
		resp, err := s.transport.RoundTrip(req)
		openTimer.Stop()
		if err != nil {
			sc.setup(nil, err)
			return
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			sc.setup(nil, fmt.Errorf("h2mux: unexpected status %d %s", resp.StatusCode, resp.Status))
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
	if s.closed.Load() {
		return true
	}
	state := s.clientConn.State()
	return state.Closed || state.Closing
}

func (s *h2MuxClientSession) IsStreamIDFull() bool {
	return !s.clientConn.CanTakeNewRequest()
}

func (s *h2MuxClientSession) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.closeErr = s.clientConn.Close()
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
	deadlineTimer    *time.Timer
	deadlineGen      uint64
	deadlineExceeded atomic.Bool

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
	if c.deadlineExceeded.Load() {
		return 0, errH2Timeout
	}
	<-c.ready
	if c.reader == nil {
		if c.deadlineExceeded.Load() {
			return 0, errH2Timeout
		}
		return 0, c.readErr
	}
	n, err := c.reader.Read(p)
	if err != nil && c.deadlineExceeded.Load() {
		return n, errH2Timeout
	}
	return n, err
}

func (c *h2StreamConn) Write(p []byte) (int, error) {
	if c.deadlineExceeded.Load() {
		return 0, errH2Timeout
	}
	n, err := c.writer.Write(p)
	if err != nil {
		if c.deadlineExceeded.Load() {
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
		c.deadlineGen++
		if c.deadlineTimer != nil {
			c.deadlineTimer.Stop()
			c.deadlineTimer = nil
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

func (c *h2StreamConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *h2StreamConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }

func (c *h2StreamConn) SetDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if c.closed.Load() {
		return nil
	}
	c.deadlineGen++
	gen := c.deadlineGen
	if t.IsZero() {
		if c.deadlineTimer != nil {
			c.deadlineTimer.Stop()
			c.deadlineTimer = nil
		}
		c.deadlineExceeded.Store(false)
		return nil
	}
	d := time.Until(t)
	if d <= 0 {
		if c.deadlineTimer != nil {
			c.deadlineTimer.Stop()
			c.deadlineTimer = nil
		}
		c.deadlineExceeded.Store(true)
		go func() {
			c.deadlineMu.Lock()
			stale := c.deadlineGen != gen || c.closed.Load()
			c.deadlineMu.Unlock()
			if !stale {
				_ = c.Close()
			}
		}()
		return nil
	}
	c.deadlineExceeded.Store(false)
	if c.deadlineTimer != nil {
		c.deadlineTimer.Stop()
	}
	c.deadlineTimer = time.AfterFunc(d, func() {
		c.deadlineMu.Lock()
		if c.deadlineGen != gen || c.closed.Load() {
			c.deadlineMu.Unlock()
			return
		}
		c.deadlineExceeded.Store(true)
		c.deadlineMu.Unlock()
		_ = c.Close()
	})
	return nil
}
