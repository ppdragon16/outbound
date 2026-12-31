package ws

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/protocol"
	"github.com/gorilla/websocket"
)

const defaultEarlyDataDialTimeout = 15 * time.Second

var emptyTCPAddr = &net.TCPAddr{}

// earlyDataConn defers the WebSocket HTTP Upgrade until the first Write so
// up to maxEarlyData bytes can ride base64url-encoded inside the handshake
// header (typically Sec-WebSocket-Protocol).
type earlyDataConn struct {
	ws          *Ws
	dialTimeout time.Duration
	ctx         context.Context
	cancel      context.CancelFunc

	dialMu          sync.Mutex // held across the lazy handshake only
	dlMu            sync.Mutex // guards rawReadDeadline, writeDeadline, and deadline forwarding to conn
	dialDone        chan struct{}
	dialed          atomic.Bool
	conn            *conn
	dialErr         error
	readDeadline    protocol.Deadline
	rawReadDeadline time.Time
	writeDeadline   time.Time
	closed          atomic.Bool
	closeOnce       sync.Once
}

func newEarlyDataConn(ws *Ws, dialTimeout time.Duration) *earlyDataConn {
	if dialTimeout <= 0 {
		dialTimeout = defaultEarlyDataDialTimeout
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &earlyDataConn{
		ws:          ws,
		dialTimeout: dialTimeout,
		ctx:         ctx,
		cancel:      cancel,
		dialDone:    make(chan struct{}),
	}
}

func (c *earlyDataConn) finishDialLocked(wc *conn, err error) {
	c.dlMu.Lock()
	c.conn = wc
	c.dialErr = err
	c.dialed.Store(true)
	c.readDeadline.Close()
	c.dlMu.Unlock()
	close(c.dialDone)
}

func (c *earlyDataConn) dialWithEarlyData(earlyData []byte) (*conn, int, error) {
	c.dialMu.Lock()

	if c.dialed.Load() {
		wc, err := c.conn, c.dialErr
		c.dialMu.Unlock()
		return wc, 0, err
	}
	if c.closed.Load() {
		c.finishDialLocked(nil, net.ErrClosed)
		c.dialMu.Unlock()
		return nil, 0, net.ErrClosed
	}

	c.dlMu.Lock()
	wdl := c.writeDeadline
	c.dlMu.Unlock()
	if !wdl.IsZero() && !time.Now().Before(wdl) {
		c.dialMu.Unlock()
		return nil, 0, os.ErrDeadlineExceeded
	}

	edLen := min(len(earlyData), c.ws.maxEarlyData)
	hdr := c.ws.header
	if edLen > 0 {
		hdr = c.ws.header.Clone()
		hdr.Set(c.ws.earlyDataHeaderName, base64.RawURLEncoding.EncodeToString(earlyData[:edLen]))
	}

	deadline := time.Now().Add(c.dialTimeout)
	if !wdl.IsZero() && wdl.Before(deadline) {
		deadline = wdl
	}
	dctx, dcancel := context.WithDeadline(c.ctx, deadline)
	rc, err := c.ws.dialWS(dctx, hdr)
	dcancel()
	if err != nil {
		werr := fmt.Errorf("[Ws]: dial to %s: %w", c.ws.wsAddr, err)
		if c.closed.Load() {
			werr = net.ErrClosed
		}
		c.finishDialLocked(nil, werr)
		c.dialMu.Unlock()
		return nil, 0, werr
	}

	wc := newConn(rc)
	if c.closed.Load() {
		_ = rc.Close()
		c.finishDialLocked(nil, net.ErrClosed)
		c.dialMu.Unlock()
		return nil, 0, net.ErrClosed
	}
	c.dlMu.Lock()
	if c.closed.Load() {
		c.dlMu.Unlock()
		_ = rc.Close()
		c.finishDialLocked(nil, net.ErrClosed)
		c.dialMu.Unlock()
		return nil, 0, net.ErrClosed
	}
	if !c.rawReadDeadline.IsZero() {
		_ = wc.Conn.SetReadDeadline(c.rawReadDeadline)
	}
	if !c.writeDeadline.IsZero() {
		_ = wc.Conn.SetWriteDeadline(c.writeDeadline)
	}
	needRemainder := edLen < len(earlyData)
	if needRemainder {
		// Hold wc.writeMu before publishing dialed=true so concurrent Writes
		// cannot interleave between earlyData[:edLen] and earlyData[edLen:].
		wc.writeMu.Lock()
	}
	c.conn = wc
	c.dialErr = nil
	c.dialed.Store(true)
	c.readDeadline.Close()
	c.dlMu.Unlock()
	close(c.dialDone)
	// Release dialMu before the blocking remainder write so Close() can
	// immediately close c.conn while wc.writeMu preserves frame ordering.
	c.dialMu.Unlock()
	if needRemainder {
		werr := wc.Conn.WriteMessage(websocket.BinaryMessage, earlyData[edLen:])
		wc.writeMu.Unlock()
		if werr != nil {
			return wc, edLen, werr
		}
		return wc, len(earlyData), nil
	}
	return wc, edLen, nil
}

func (c *earlyDataConn) Read(b []byte) (int, error) {
	if c.dialed.Load() {
		if c.conn == nil {
			return 0, c.dialErr
		}
		return c.conn.Read(b)
	}
	for {
		dlCh := c.readDeadline.Wait()
		select {
		case <-c.dialDone:
			if c.conn == nil {
				return 0, c.dialErr
			}
			return c.conn.Read(b)
		case <-dlCh:
			if c.dialed.Load() {
				continue
			}
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func (c *earlyDataConn) Write(b []byte) (int, error) {
	if c.dialed.Load() {
		if c.conn == nil {
			return 0, c.dialErr
		}
		return c.conn.Write(b)
	}
	wc, consumed, err := c.dialWithEarlyData(b)
	if err != nil {
		return consumed, err
	}
	if consumed < len(b) {
		n, werr := wc.Write(b[consumed:])
		return consumed + n, werr
	}
	return consumed, nil
}

func (c *earlyDataConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		// Abort any in-flight DialContext before acquiring dialMu so Close never
		// blocks on a stalled TCP/TLS handshake.
		c.cancel()
		c.readDeadline.Close()

		c.dialMu.Lock()
		defer c.dialMu.Unlock()
		if c.conn != nil {
			err = c.conn.Close()
		} else if !c.dialed.Load() {
			c.finishDialLocked(nil, net.ErrClosed)
		}
	})
	return err
}

func (c *earlyDataConn) LocalAddr() net.Addr {
	if c.dialed.Load() && c.conn != nil {
		return c.conn.LocalAddr()
	}
	return emptyTCPAddr
}

func (c *earlyDataConn) RemoteAddr() net.Addr {
	if c.dialed.Load() && c.conn != nil {
		return c.conn.RemoteAddr()
	}
	return emptyTCPAddr
}

func (c *earlyDataConn) SetDeadline(t time.Time) error {
	if c.dialed.Load() {
		if c.conn != nil {
			return c.conn.SetDeadline(t)
		}
		return net.ErrClosed
	}
	c.dlMu.Lock()
	defer c.dlMu.Unlock()
	if c.conn != nil {
		return c.conn.SetDeadline(t)
	}
	if c.dialed.Load() {
		return net.ErrClosed
	}
	c.rawReadDeadline = t
	c.writeDeadline = t
	c.readDeadline.Set(t)
	return nil
}

func (c *earlyDataConn) SetReadDeadline(t time.Time) error {
	if c.dialed.Load() {
		if c.conn != nil {
			return c.conn.SetReadDeadline(t)
		}
		return net.ErrClosed
	}
	c.dlMu.Lock()
	defer c.dlMu.Unlock()
	if c.conn != nil {
		return c.conn.SetReadDeadline(t)
	}
	if c.dialed.Load() {
		return net.ErrClosed
	}
	c.rawReadDeadline = t
	c.readDeadline.Set(t)
	return nil
}

func (c *earlyDataConn) SetWriteDeadline(t time.Time) error {
	if c.dialed.Load() {
		if c.conn != nil {
			return c.conn.SetWriteDeadline(t)
		}
		return net.ErrClosed
	}
	c.dlMu.Lock()
	defer c.dlMu.Unlock()
	if c.conn != nil {
		return c.conn.SetWriteDeadline(t)
	}
	if c.dialed.Load() {
		return net.ErrClosed
	}
	c.writeDeadline = t
	return nil
}
