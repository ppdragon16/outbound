package http

import (
	"bufio"
	"bytes"
	"container/list"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"

	xtls "crypto/tls"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
	tls2 "github.com/daeuniverse/outbound/transport/tls"
	"golang.org/x/net/http2"
)

// httpConnectHandshakeTimeout bounds the CONNECT exchange performed on this
// conn's first write. A variable so tests can shrink it.
var httpConnectHandshakeTimeout = netproxy.DialTimeout

var (
	httpReqLineRe         = regexp.MustCompile(`^\S+ \S+ HTTP/[\d.]+$`)
	connectMethodReq      = &http.Request{Method: http.MethodConnect}
	httpConnectReaderPool = sync.Pool{
		New: func() any { return bufio.NewReader(nil) },
	}
)

type Conn struct {
	nextDialer netproxy.Dialer
	conn       net.Conn
	// established publishes the established net.Conn once handshake + initial
	// write complete, making post-handshake Read/Write lock-free.
	established atomic.Pointer[net.Conn]

	proxy        *HttpProxy
	magicNetwork string
	tgt          string

	ctxShakeFinished    context.Context
	cancelShakeFinished func()
	muShake             sync.Mutex
	muFinishShakeFuncs  sync.Mutex
	finishShakeFuncs    []func(conn net.Conn)
	preReadDeadline     protocol.Deadline
	plainReqBuf         []byte
	closed              atomic.Bool

	isH2 bool
}

func (c *Conn) SetDeadline(t time.Time) error {
	c.muFinishShakeFuncs.Lock()
	defer c.muFinishShakeFuncs.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	select {
	case <-c.ctxShakeFinished.Done():
		if c.conn == nil {
			return io.EOF
		}
		return c.conn.SetDeadline(t)
	default:
		c.preReadDeadline.Set(t)
		c.finishShakeFuncs = append(c.finishShakeFuncs, func(conn net.Conn) {
			_ = conn.SetDeadline(t)
		})
		return nil
	}
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.muFinishShakeFuncs.Lock()
	defer c.muFinishShakeFuncs.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	select {
	case <-c.ctxShakeFinished.Done():
		if c.conn == nil {
			return io.EOF
		}
		return c.conn.SetReadDeadline(t)
	default:
		c.preReadDeadline.Set(t)
		c.finishShakeFuncs = append(c.finishShakeFuncs, func(conn net.Conn) {
			_ = conn.SetReadDeadline(t)
		})
		return nil
	}
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.muFinishShakeFuncs.Lock()
	defer c.muFinishShakeFuncs.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	select {
	case <-c.ctxShakeFinished.Done():
		if c.conn == nil {
			return io.EOF
		}
		return c.conn.SetWriteDeadline(t)
	default:
		c.finishShakeFuncs = append(c.finishShakeFuncs, func(conn net.Conn) {
			_ = conn.SetWriteDeadline(t)
		})
		return nil
	}
}

func NewConn(nextDialer netproxy.Dialer, proxy *HttpProxy, addr string, network string) *Conn {
	ctxShakeFinished, cancelShakeFinished := context.WithCancel(context.Background())
	return &Conn{
		nextDialer:          nextDialer,
		proxy:               proxy,
		tgt:                 addr,
		magicNetwork:        network,
		ctxShakeFinished:    ctxShakeFinished,
		cancelShakeFinished: cancelShakeFinished,
		preReadDeadline:     protocol.MakeDeadline(),
	}
}

// publishConn atomically publishes the established connection, replays and
// clears queued pre-handshake deadline setters, and releases waiting readers.
// When publishFast is true, it also stores conn in c.established for lock-free
// post-handshake Read/Write; callers that still need to emit the initial
// payload under muShake pass publishFast=false and store c.established right
// after that write finishes.
// If Close ran concurrently while the handshake was in flight, publishConn
// closes conn immediately and returns net.ErrClosed.
func (c *Conn) publishConn(conn net.Conn, isH2, publishFast bool) error {
	c.muFinishShakeFuncs.Lock()
	defer c.muFinishShakeFuncs.Unlock()
	if c.closed.Load() {
		c.finishShakeFuncs = nil
		c.cancelShakeFinished()
		if conn != nil {
			_ = conn.Close()
		}
		return net.ErrClosed
	}
	c.conn = conn
	c.isH2 = isH2
	for _, f := range c.finishShakeFuncs {
		f(conn)
	}
	c.finishShakeFuncs = nil
	c.preReadDeadline.Set(time.Time{})
	if publishFast {
		c.established.Store(&conn)
	}
	c.cancelShakeFinished()
	return nil
}

func (c *Conn) Write(b []byte) (n int, err error) {
	if p := c.established.Load(); p != nil {
		if c.closed.Load() {
			return 0, net.ErrClosed
		}
		return (*p).Write(b)
	}

	c.muShake.Lock()
	defer c.muShake.Unlock()

	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if p := c.established.Load(); p != nil {
		return (*p).Write(b)
	}

	c.muFinishShakeFuncs.Lock()
	existingConn := c.conn
	c.muFinishShakeFuncs.Unlock()

	select {
	case <-c.ctxShakeFinished.Done():
		if existingConn == nil {
			return 0, io.EOF
		}
		return existingConn.Write(b)
	default:
		// Handshake
		handshakeDone := true
		defer func() {
			if handshakeDone {
				c.preReadDeadline.Set(time.Time{})
				c.cancelShakeFinished()
			}
		}()
		var probe []byte
		if len(c.plainReqBuf) > 0 {
			const maxPlainReqBuf = 64 << 10
			if len(c.plainReqBuf)+len(b) > maxPlainReqBuf {
				c.plainReqBuf = nil
				return 0, errors.New("http proxy plain request header too large")
			}
			c.plainReqBuf = append(c.plainReqBuf, b...)
			probe = c.plainReqBuf
		} else {
			probe = b
		}
		_, firstLine, _ := bufio.ScanLines(probe, true)
		isHttpReq := len(c.plainReqBuf) > 0 || httpReqLineRe.Match(firstLine)
		plainHTTPForward := isHttpReq && !c.proxy.https

		var req *http.Request
		var plainTrailing []byte
		directHTTP1Connect := !plainHTTPForward && !c.proxy.transport && !c.proxy.https
		if plainHTTPForward {
			// HTTP Request: parse only the header block and retain any bytes
			// coalesced after \r\n\r\n (partial POST/PUT body, chunked prefix,
			// pipelined request, or Upgrade payload) verbatim so split-body
			// requests are streamed instead of failing req.WriteProxy.
			r := bytes.NewReader(probe)
			br := httpConnectReaderPool.Get().(*bufio.Reader)
			br.Reset(r)
			req, err = http.ReadRequest(br)
			if err != nil {
				br.Reset(nil)
				httpConnectReaderPool.Put(br)
				if errors.Is(err, io.ErrUnexpectedEOF) {
					// Buffer partial headers and wait for more data without
					// marking the handshake finished.
					if len(c.plainReqBuf) == 0 {
						c.plainReqBuf = append([]byte(nil), b...)
					}
					handshakeDone = false
					return len(b), nil
				}
				c.plainReqBuf = nil
				return 0, err
			}
			// Compute the exact header end offset in probe rather than using
			// br.Buffered(), which only reflects bytes prefetched into bufio's
			// 4 KiB buffer and would drop any remaining bytes still in r.
			consumed := len(probe) - r.Len() - br.Buffered()
			br.Reset(nil)
			httpConnectReaderPool.Put(br)
			if consumed < len(probe) {
				plainTrailing = probe[consumed:]
			}
			c.plainReqBuf = nil

			req.URL.Scheme = "http"
			req.URL.Host = c.tgt
		} else if !directHTTP1Connect {
			// Arbitrary TCP

			// HACK. http.ReadRequest also does this.
			reqURL, err := url.Parse("http://" + c.tgt)
			if err != nil {
				return 0, err
			}
			method := "CONNECT"
			if !c.proxy.transport {
				reqURL.Scheme = ""
			} else {
				method = "PUT"
			}

			req, err = http.NewRequest(method, reqURL.String(), nil)
			if err != nil {
				return 0, err
			}
		}
		var proxyAuth string
		if c.proxy.HaveAuth {
			proxyAuth = c.proxy.basicAuth
			if proxyAuth == "" {
				proxyAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte(c.proxy.Username+":"+c.proxy.Password))
			}
		}
		if req != nil {
			if c.proxy.Host != "" {
				req.Host = c.proxy.Host
			} else if c.proxy.transport {
				req.Host = "www.example.com"
			}
			if c.proxy.transport {
				req.URL.Path = c.proxy.Path
			}
			req.Close = false
			if proxyAuth != "" {
				req.Header.Set("Proxy-Authorization", proxyAuth)
			}
			// https://www.rfc-editor.org/rfc/rfc7230#appendix-A.1.2
			// As a result, clients are encouraged not to send the Proxy-Connection header field in any requests.
			if len(req.Header.Values("Proxy-Connection")) > 0 {
				req.Header.Del("Proxy-Connection")
			}
		}

		connectHttp1 := func(rawConn net.Conn) (n int, published bool, err error) {
			// The CONNECT exchange has no caller context (this dial is lazy, so
			// DialContext never sees the write), and a proxy that accepts TCP
			// and then stays silent would wedge this first write forever — and
			// with it the connectivity check that issued it. Bound the exchange
			// with the dial budget and clear the deadline afterwards; deadlines
			// the caller set before the handshake are re-applied by
			// finishShakeFuncs once the conn is published.
			if err := rawConn.SetDeadline(time.Now().Add(httpConnectHandshakeTimeout)); err != nil {
				return 0, false, err
			}
			deadlineCleared := false
			defer func() {
				if !deadlineCleared {
					_ = rawConn.SetDeadline(time.Time{})
				}
			}()
			if plainHTTPForward {
				var hdrBuf pool.PooledBuffer
				hdrBuf.Grow(512 + len(plainTrailing))
				defer hdrBuf.Reset()
				_, _ = hdrBuf.WriteString(req.Method)
				_ = hdrBuf.WriteByte(' ')
				_, _ = hdrBuf.WriteString(req.URL.String())
				_ = hdrBuf.WriteByte(' ')
				_, _ = hdrBuf.WriteString(req.Proto)
				_, _ = hdrBuf.WriteString("\r\n")
				if req.Host != "" {
					_, _ = hdrBuf.WriteString("Host: ")
					_, _ = hdrBuf.WriteString(req.Host)
					_, _ = hdrBuf.WriteString("\r\n")
				}
				if len(req.TransferEncoding) > 0 {
					_, _ = hdrBuf.WriteString("Transfer-Encoding: ")
					for i, te := range req.TransferEncoding {
						if i > 0 {
							_, _ = hdrBuf.WriteString(", ")
						}
						_, _ = hdrBuf.WriteString(te)
					}
					_, _ = hdrBuf.WriteString("\r\n")
				} else if req.ContentLength > 0 && req.Header.Get("Content-Length") == "" {
					_, _ = hdrBuf.WriteString("Content-Length: ")
					var numBuf [20]byte
					_, _ = hdrBuf.Write(strconv.AppendInt(numBuf[:0], req.ContentLength, 10))
					_, _ = hdrBuf.WriteString("\r\n")
				}
				_ = req.Header.Write(&hdrBuf)
				_, _ = hdrBuf.WriteString("\r\n")
				if len(plainTrailing) > 0 {
					_, _ = hdrBuf.Write(plainTrailing)
				}
				if _, err = rawConn.Write(hdrBuf.Bytes()); err != nil {
					return 0, false, err
				}
				// Clear the handshake deadline before publishConn replays any
				// caller-installed pre-handshake deadlines.
				_ = rawConn.SetDeadline(time.Time{})
				deadlineCleared = true
				if err := c.publishConn(rawConn, false, true); err != nil {
					return 0, false, err
				}
				return len(b), true, nil
			} else {
				readReq := req
				if directHTTP1Connect {
					host := c.tgt
					if c.proxy.Host != "" {
						host = c.proxy.Host
					}
					need := 26 + len(host) + len(c.tgt) + len(proxyAuth) + 28
					var stackBuf [256]byte
					var reqBytes []byte
					if need <= len(stackBuf) {
						reqBytes = stackBuf[:0]
					} else {
						reqBytes = make([]byte, 0, need)
					}
					reqBytes = append(reqBytes, "CONNECT "...)
					reqBytes = append(reqBytes, c.tgt...)
					reqBytes = append(reqBytes, " HTTP/1.1\r\nHost: "...)
					reqBytes = append(reqBytes, host...)
					reqBytes = append(reqBytes, "\r\n"...)
					if proxyAuth != "" {
						reqBytes = append(reqBytes, "Proxy-Authorization: "...)
						reqBytes = append(reqBytes, proxyAuth...)
						reqBytes = append(reqBytes, "\r\n"...)
					}
					reqBytes = append(reqBytes, "\r\n"...)
					if _, err = rawConn.Write(reqBytes); err != nil {
						return 0, false, err
					}
					readReq = connectMethodReq
				} else {
					err = req.WriteProxy(rawConn)
					if err != nil {
						return 0, false, err
					}
				}
				// We should read tcp connection here, and we will be guaranteed higher priority by chShakeFinished.
				//
				// The reader stays in the read path: http.ReadResponse fills
				// its whole window per read, so a proxy that pre-fetched the
				// target's banner (or a remote-first target whose bytes are
				// coalesced with the 200 response) leaves payload buffered here
				// while rawConn is already drained. Reading the raw conn later
				// would drop it and wedge the tunnel. Only this branch wraps:
				// the isHttpReq path above never allocates a reader.
				br := httpConnectReaderPool.Get().(*bufio.Reader)
				br.Reset(rawConn)
				resp, err := http.ReadResponse(br, readReq)
				if err != nil {
					br.Reset(nil)
					httpConnectReaderPool.Put(br)
					if resp != nil {
						resp.Body.Close()
					}
					return 0, false, err
				}
				resp.Body.Close()
				if resp.StatusCode != 200 {
					br.Reset(nil)
					httpConnectReaderPool.Put(br)
					err = fmt.Errorf("connect server using proxy error, StatusCode [%d]", resp.StatusCode)
					return 0, false, err
				}
				_ = rawConn.SetDeadline(time.Time{})
				deadlineCleared = true
				var buffered net.Conn = rawConn
				if br.Buffered() > 0 {
					buffered = netproxy.NewBufferedConn(rawConn, br)
				} else {
					br.Reset(nil)
					httpConnectReaderPool.Put(br)
				}
				// Publish for Read/Close/deadlines now, but defer c.established
				// until after buffered.Write(b) completes so concurrent Writes
				// stay serialized behind muShake until the initial payload lands.
				if err := c.publishConn(buffered, false, false); err != nil {
					return 0, false, err
				}
				n, werr := buffered.Write(b)
				c.established.Store(&buffered)
				return n, true, werr
			}
		}

		// Thanks to v2fly/v2ray-core.
		connectHttp2 := func(rawConn net.Conn, h2clientConn *http2.ClientConn, req *http.Request, payload []byte) (conn *http2Conn, n int, err error) {
			pr, pw := io.Pipe()
			req.Body = pr

			var pErr error
			// Buffered so the writer goroutine can always finish, even when an
			// error path returns first (an unbuffered send would leak it).
			done := make(chan struct{}, 1)

			go func() {
				_, pErr = pw.Write(payload)
				done <- struct{}{}
			}()

			resp, err := h2clientConn.RoundTrip(req) // nolint: bodyclose
			if err != nil {
				// Release the body writer and wait for it to finish before returning.
				_ = pw.CloseWithError(err)
				<-done
				return nil, 0, err
			}

			if resp.StatusCode != http.StatusOK {
				_ = pw.Close()
				_ = resp.Body.Close()
				<-done
				return nil, 0, fmt.Errorf("proxy responded with non 200 code: %v", resp.Status)
			}

			<-done
			if pErr != nil {
				_ = pw.CloseWithError(pErr)
				_ = resp.Body.Close()
				return nil, 0, pErr
			}
			return newHTTP2Conn(rawConn, pw, resp.Body), len(payload), nil
		}

		// connectHttp2Bounded bounds the h2 CONNECT setup. A cancelable context
		// aborts only this CONNECT stream on timeout without tearing down the
		// shared H2 underlay used by other active streams; on success it is
		// kept alive until http2Conn.Close. An unbuffered result channel paired
		// with done guarantees unambiguous ownership transfer: either the main
		// goroutine receives the conn, or the worker sees <-done and closes it.
		connectHttp2Bounded := func(rawConn net.Conn, h2clientConn *http2.ClientConn, req *http.Request) (conn *http2Conn, n int, err error) {
			type result struct {
				conn *http2Conn
				n    int
				err  error
			}
			// Copy caller's slice before spawning so an early timeout return
			// never races with the caller reusing b.
			payload := append([]byte(nil), b...)
			reqCtx, reqCancel := context.WithCancel(context.Background())
			req = req.WithContext(reqCtx)
			ch := make(chan result)
			done := make(chan struct{})
			go func() {
				conn, n, err := connectHttp2(rawConn, h2clientConn, req, payload)
				if conn != nil {
					conn.cancel = reqCancel
				}
				select {
				case ch <- result{conn, n, err}:
				case <-done:
					if conn != nil {
						_ = conn.Close()
					} else {
						reqCancel()
					}
				}
			}()
			timer := time.NewTimer(httpConnectHandshakeTimeout)
			defer timer.Stop()
			select {
			case r := <-ch:
				if r.err != nil {
					reqCancel()
				}
				return r.conn, r.n, r.err
			case <-timer.C:
				close(done)
				reqCancel()
				return nil, 0, errors.New("http proxy CONNECT over h2 timed out")
			}
		}

		if !c.proxy.https {
			ctx, cancel := netproxy.NewDialTimeoutContext()
			defer cancel()
			conn, err := c.nextDialer.DialContext(ctx, c.magicNetwork, c.proxy.Addr)
			if err != nil {
				return 0, err
			}
			n, published, err := connectHttp1(conn)
			if err != nil {
				if !published {
					_ = conn.Close()
					return 0, err
				}
				return n, err
			}
			return n, nil
		}

		pool := c.proxy.h2Pool
		if pool == nil {
			pool = connPool
		}
		rawConn, h2Conn, err := pool.GetConn(c.nextDialer, c.proxy.Addr, c.magicNetwork)
		if err != nil {
			return 0, err
		}
		if h2Conn != nil {
			proxyConn, n, err := connectHttp2Bounded(rawConn, h2Conn, req)
			if err != nil {
				return 0, err
			}
			if err := c.publishConn(proxyConn, true, true); err != nil {
				return 0, err
			}
			return n, nil
		} else {
			// Reuse the already-negotiated HTTP/1.1 TLS connection from GetConn
			// rather than leaking rawConn and dialing a second connection.
			n, published, err := connectHttp1(rawConn)
			if err != nil {
				if !published {
					_ = rawConn.Close()
					return 0, err
				}
				return n, err
			}
			return n, nil
		}
	}
}

func (c *Conn) Read(b []byte) (n int, err error) {
	if p := c.established.Load(); p != nil {
		return (*p).Read(b)
	}
	dlCh := c.preReadDeadline.Wait()
	select {
	case <-c.ctxShakeFinished.Done():
	case <-dlCh:
		return 0, os.ErrDeadlineExceeded
	}
	if p := c.established.Load(); p != nil {
		return (*p).Read(b)
	}
	c.muFinishShakeFuncs.Lock()
	conn := c.conn
	closed := c.closed.Load()
	c.muFinishShakeFuncs.Unlock()
	if conn == nil {
		if closed {
			return 0, net.ErrClosed
		}
		return 0, io.EOF
	}
	return conn.Read(b)
}

// WriteTo implements io.WriterTo so plain HTTP/1.1 CONNECT tunnels can hit
// kernel splice(2) via netproxy.CopyPooledOrSplice once handshaken.
func (c *Conn) WriteTo(w io.Writer) (int64, error) {
	if p := c.established.Load(); p != nil {
		return netproxy.CopyPooledOrSplice(w, *p)
	}
	dlCh := c.preReadDeadline.Wait()
	select {
	case <-c.ctxShakeFinished.Done():
	case <-dlCh:
		return 0, os.ErrDeadlineExceeded
	}
	if p := c.established.Load(); p != nil {
		return netproxy.CopyPooledOrSplice(w, *p)
	}
	c.muFinishShakeFuncs.Lock()
	conn := c.conn
	closed := c.closed.Load()
	c.muFinishShakeFuncs.Unlock()
	if conn == nil {
		if closed {
			return 0, net.ErrClosed
		}
		// io.WriterTo must return nil on clean EOF rather than io.EOF.
		return 0, nil
	}
	return netproxy.CopyPooledOrSplice(w, conn)
}

// ReadFrom implements io.ReaderFrom so plain HTTP/1.1 CONNECT tunnels can hit
// kernel splice(2) via netproxy.CopyPooledOrSplice once established.
func (c *Conn) ReadFrom(r io.Reader) (int64, error) {
	if p := c.established.Load(); p != nil {
		return netproxy.CopyPooledOrSplice(*p, r)
	}
	var total int64
	buf := pool.GetBuffer(32 << 10)
	defer func() {
		if buf != nil {
			pool.PutBuffer(buf)
		}
	}()
	for c.established.Load() == nil {
		nr, rerr := r.Read(buf)
		if nr > 0 {
			nw, werr := c.Write(buf[:nr])
			total += int64(nw)
			if werr != nil {
				return total, werr
			}
			if nw != nr {
				return total, io.ErrShortWrite
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
	}
	pool.PutBuffer(buf)
	buf = nil
	if p := c.established.Load(); p != nil {
		n, err := netproxy.CopyPooledOrSplice(*p, r)
		return total + n, err
	}
	return total, nil
}

func (c *Conn) Close() error {
	c.muFinishShakeFuncs.Lock()
	if c.closed.Load() {
		c.muFinishShakeFuncs.Unlock()
		return nil
	}
	c.closed.Store(true)
	conn := c.conn
	c.finishShakeFuncs = nil
	c.preReadDeadline.Set(time.Time{})
	c.muFinishShakeFuncs.Unlock()
	c.cancelShakeFinished()
	if conn != nil {
		// For HTTP/1.1 this closes the dedicated proxy TCP/TLS conn; for HTTP/2
		// this calls (*http2Conn).Close(), which closes only the stream's pipe
		// and response body without tearing down the pooled H2 transport conn.
		return conn.Close()
	}
	return nil
}

// CloseWrite half-closes the write side of the tunneled connection. Only the
// plain HTTP/1 CONNECT path supports a transport FIN; an h2 stream has no
// half-close without RST semantics, so it stays a no-op there.
func (c *Conn) CloseWrite() error {
	c.muFinishShakeFuncs.Lock()
	conn := c.conn
	isH2 := c.isH2
	c.muFinishShakeFuncs.Unlock()
	if isH2 || conn == nil {
		return nil
	}
	if cw, ok := conn.(netproxy.CloseWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *Conn) LocalAddr() net.Addr {
	c.muFinishShakeFuncs.Lock()
	conn := c.conn
	c.muFinishShakeFuncs.Unlock()
	if conn == nil {
		return &net.TCPAddr{}
	}
	return conn.LocalAddr()
}

func (c *Conn) RemoteAddr() net.Addr {
	c.muFinishShakeFuncs.Lock()
	conn := c.conn
	c.muFinishShakeFuncs.Unlock()
	if conn == nil {
		return &net.TCPAddr{}
	}
	return conn.RemoteAddr()
}

func newHTTP2Conn(c net.Conn, pipedReqBody *io.PipeWriter, respBody io.ReadCloser) *http2Conn {
	return &http2Conn{Conn: c, in: pipedReqBody, out: respBody}
}

type h2Deadline struct {
	timer    *time.Timer
	deadline time.Time
	expired  bool
	inFlight int
}

type http2Conn struct {
	net.Conn
	in     *io.PipeWriter
	out    io.ReadCloser
	cancel context.CancelFunc

	dlMu    sync.Mutex
	closed  bool
	readDL  h2Deadline
	writeDL h2Deadline
}

func (h *http2Conn) SetDeadline(t time.Time) error {
	if err := h.SetReadDeadline(t); err != nil {
		return err
	}
	return h.SetWriteDeadline(t)
}

func (h *http2Conn) setDirDeadline(d *h2Deadline, t time.Time) error {
	h.dlMu.Lock()
	if h.closed {
		h.dlMu.Unlock()
		return net.ErrClosed
	}
	if d.timer != nil {
		d.timer.Stop()
	}
	d.deadline = t
	if t.IsZero() {
		d.expired = false
		h.dlMu.Unlock()
		return nil
	}
	dur := time.Until(t)
	if dur <= 0 {
		d.expired = true
		abort := d.inFlight > 0
		cancel := h.cancel
		h.dlMu.Unlock()
		if abort && cancel != nil {
			cancel()
		}
		return nil
	}
	d.expired = false
	if d.timer == nil {
		d.timer = time.AfterFunc(dur, func() { h.onDirTimeout(d) })
	} else {
		d.timer.Reset(dur)
	}
	h.dlMu.Unlock()
	return nil
}

func (h *http2Conn) onDirTimeout(d *h2Deadline) {
	h.dlMu.Lock()
	if h.closed || d.deadline.IsZero() {
		h.dlMu.Unlock()
		return
	}
	if rem := time.Until(d.deadline); rem > 0 {
		if d.timer != nil {
			d.timer.Reset(rem)
		}
		h.dlMu.Unlock()
		return
	}
	d.expired = true
	abort := d.inFlight > 0
	cancel := h.cancel
	h.dlMu.Unlock()
	if abort && cancel != nil {
		cancel()
	}
}

func (h *http2Conn) SetReadDeadline(t time.Time) error {
	return h.setDirDeadline(&h.readDL, t)
}

func (h *http2Conn) SetWriteDeadline(t time.Time) error {
	return h.setDirDeadline(&h.writeDL, t)
}

func (h *http2Conn) Read(p []byte) (n int, err error) {
	h.dlMu.Lock()
	if h.closed {
		h.dlMu.Unlock()
		return 0, net.ErrClosed
	}
	if h.readDL.expired {
		h.dlMu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	h.readDL.inFlight++
	h.dlMu.Unlock()

	n, err = h.out.Read(p)

	h.dlMu.Lock()
	h.readDL.inFlight--
	timedOut := h.readDL.expired && err != nil && !h.closed
	h.dlMu.Unlock()
	if timedOut {
		return n, os.ErrDeadlineExceeded
	}
	return n, err
}

func (h *http2Conn) Write(p []byte) (n int, err error) {
	h.dlMu.Lock()
	if h.closed {
		h.dlMu.Unlock()
		return 0, net.ErrClosed
	}
	if h.writeDL.expired {
		h.dlMu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	h.writeDL.inFlight++
	h.dlMu.Unlock()

	n, err = h.in.Write(p)

	h.dlMu.Lock()
	h.writeDL.inFlight--
	timedOut := h.writeDL.expired && err != nil && !h.closed
	h.dlMu.Unlock()
	if timedOut {
		return n, os.ErrDeadlineExceeded
	}
	return n, err
}

func (h *http2Conn) Close() error {
	h.dlMu.Lock()
	h.closed = true
	if h.readDL.timer != nil {
		h.readDL.timer.Stop()
	}
	if h.writeDL.timer != nil {
		h.writeDL.timer.Stop()
	}
	cancel := h.cancel
	h.dlMu.Unlock()

	h.in.Close()
	err := h.out.Close()
	if cancel != nil {
		cancel()
	}
	return err
}

type h2Conn struct {
	rawConn net.Conn
	h2Conn  *http2.ClientConn
}

type poolIdent struct {
	ele  *list.Element
	addr string
}
type h2ConnsPool struct {
	mu           sync.Mutex
	closed       bool
	h2ConnsPool  map[string]*list.List
	h2Conn2Ident map[*http2.ClientConn]*poolIdent
	addr2Dialer  sync.Map
	addr2Somark  sync.Map
}

func newH2ConnsPool() *h2ConnsPool {
	return &h2ConnsPool{
		h2ConnsPool:  make(map[string]*list.List),
		h2Conn2Ident: make(map[*http2.ClientConn]*poolIdent),
	}
}

func (p *h2ConnsPool) Reset() {
	p.mu.Lock()
	p.closed = false
	p.mu.Unlock()
}

// Close closes every pooled HTTP/2 client connection and its underlying raw
// connection, stopping their readLoop goroutines on proxy disconnect/reload.
func (p *h2ConnsPool) Close() error {
	p.mu.Lock()
	p.closed = true
	var toClose []*h2Conn
	for _, conns := range p.h2ConnsPool {
		for e := conns.Front(); e != nil; e = e.Next() {
			if hc, ok := e.Value.(*h2Conn); ok && hc != nil {
				toClose = append(toClose, hc)
			}
		}
	}
	p.h2ConnsPool = make(map[string]*list.List)
	p.h2Conn2Ident = make(map[*http2.ClientConn]*poolIdent)
	p.mu.Unlock()

	var firstErr error
	for _, hc := range toClose {
		if hc.h2Conn != nil {
			if err := hc.h2Conn.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if hc.rawConn != nil {
			if err := hc.rawConn.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (p *h2ConnsPool) registerAddrToDialerMapping(addr string, dialer netproxy.Dialer) {
	p.addr2Dialer.Store(addr, dialer)
}
func (p *h2ConnsPool) registerAddrToMagicNetworkMapping(addr string, magicNetwork string) {
	p.addr2Somark.Store(addr, magicNetwork)
}

func (p *h2ConnsPool) GetConn(nextDialer netproxy.Dialer, addr string, magicNetwork string) (net.Conn, *http2.ClientConn, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, nil, net.ErrClosed
	}
	if conns := p.h2ConnsPool[addr]; conns != nil {
		for e := conns.Front(); e != nil; e = e.Next() {
			hc := e.Value.(*h2Conn)
			if hc.h2Conn.CanTakeNewRequest() {
				p.mu.Unlock()
				return hc.rawConn, hc.h2Conn, nil
			}
		}
	}
	p.mu.Unlock()

	// New.
	ctx, cancel := netproxy.NewDialTimeoutContext()
	defer cancel()
	rawConn, err := nextDialer.DialContext(ctx, magicNetwork, addr)
	if err != nil {
		return nil, nil, fmt.Errorf("h2ConnsPool.GetClientConn: %w", err)
	}
	nextProto := ""
	switch tlsConn := rawConn.(type) {
	case *tls2.RealityUConn:
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, nil, err
		}
		nextProto = tlsConn.ConnectionState().NegotiatedProtocol
		if nextProto == "" {
			nextProto = "h2"
		}
	case *utls.UConn:
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, nil, err
		}
		nextProto = tlsConn.ConnectionState().NegotiatedProtocol
	case *utls.Conn:
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, nil, err
		}
		nextProto = tlsConn.ConnectionState().NegotiatedProtocol
	case *xtls.Conn:
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, nil, err
		}
		nextProto = tlsConn.ConnectionState().NegotiatedProtocol
	}

	switch nextProto {
	case "", "http/1.1":
		return rawConn, nil, nil
	case "h2":
		t := http2.Transport{
			ConnPool: p,
		}
		h2clientConn, err := t.NewClientConn(rawConn)
		if err != nil {
			_ = rawConn.Close()
			return nil, nil, err
		}
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			_ = h2clientConn.Close()
			_ = rawConn.Close()
			return nil, nil, net.ErrClosed
		}
		conns := p.h2ConnsPool[addr]
		if conns == nil {
			conns = list.New()
			p.h2ConnsPool[addr] = conns
		}
		ele := conns.PushFront(&h2Conn{
			rawConn: rawConn,
			h2Conn:  h2clientConn,
		})
		p.h2Conn2Ident[h2clientConn] = &poolIdent{
			ele:  ele,
			addr: addr,
		}
		p.mu.Unlock()
		if !h2clientConn.CanTakeNewRequest() {
			// readLoop may have exited and invoked MarkDead before we inserted
			// h2Conn2Ident; evict immediately so a dead conn cannot linger.
			p.MarkDead(h2clientConn)
		}
		p.registerAddrToDialerMapping(addr, nextDialer)
		p.registerAddrToMagicNetworkMapping(addr, magicNetwork)
		return rawConn, h2clientConn, nil
	default:
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("negotiated unsupported application layer protocol: %v", nextProto)
	}
}

func (p *h2ConnsPool) GetClientConn(req *http.Request, addr string) (*http2.ClientConn, error) {
	dVal, ok := p.addr2Dialer.Load(addr)
	if !ok {
		return nil, fmt.Errorf("no valid dialer for h2ConnsPool.GetClientConn")
	}
	d, ok := dVal.(netproxy.Dialer)
	if !ok {
		return nil, fmt.Errorf("invalid dialer type for h2ConnsPool.GetClientConn: %T", dVal)
	}
	netVal, ok := p.addr2Somark.Load(addr)
	magicNetwork, _ := netVal.(string)
	if !ok || magicNetwork == "" {
		magicNetwork = "tcp"
	}
	rawConn, h2Conn, err := p.GetConn(d, addr, magicNetwork)
	if err != nil {
		return nil, err
	}
	if h2Conn == nil {
		if rawConn != nil {
			_ = rawConn.Close()
		}
		return nil, fmt.Errorf("h2ConnsPool.GetClientConn: peer did not negotiate h2")
	}
	return h2Conn, nil
}

func (p *h2ConnsPool) MarkDead(h2c *http2.ClientConn) {
	p.mu.Lock()
	ident, ok := p.h2Conn2Ident[h2c]
	if !ok {
		p.mu.Unlock()
		return
	}
	delete(p.h2Conn2Ident, h2c)
	if conns := p.h2ConnsPool[ident.addr]; conns != nil {
		conns.Remove(ident.ele)
		if conns.Len() == 0 {
			delete(p.h2ConnsPool, ident.addr)
		}
	}
	p.mu.Unlock()
}

var connPool = newH2ConnsPool()
