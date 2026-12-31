package xhttp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/http3"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

const (
	// ConnIdleTimeout defines the maximum idle lifetime for underlying HTTP/QUIC
	// connections.
	ConnIdleTimeout = 300 * time.Second
	// DefaultH3KeepAlivePeriod matches quic-go's default keepalive interval.
	DefaultH3KeepAlivePeriod = 10 * time.Second
	// DefaultH2KeepAlivePeriod matches Chrome's HTTP/2 ping keepalive interval.
	DefaultH2KeepAlivePeriod = 45 * time.Second
	maxDiscardRespBytes      = 64 << 10
)

type DialRawFunc func(ctx context.Context) (net.Conn, error)
type DialTLSFunc func(ctx context.Context) (net.Conn, error)
type DialQUICFunc func(ctx context.Context, cfg *quic.Config) (quic.EarlyConnection, error)

type TransportMaker func() http.RoundTripper

// TransportOptions configures a single HTTP/1.1, HTTP/2, or HTTP/3 RoundTripper.
type TransportOptions struct {
	UseTLS          bool
	ALPN            []string
	KeepAlivePeriod time.Duration
	DialRaw         DialRawFunc
	DialTLS         DialTLSFunc
	DialQUIC        DialQUICFunc
}

type trackedConn struct {
	net.Conn
	onClose func()
	once    sync.Once
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.onClose)
	return err
}

// trackedTransportCloser wraps http.Transport / http2.Transport so Close()
// tears down active dialed net.Conns immediately instead of waiting for
// ConnIdleTimeout (300s).
type trackedTransportCloser struct {
	http.RoundTripper
	closeIdle func()
	mu        sync.Mutex
	closed    bool
	conns     map[*trackedConn]struct{}
}

func (t *trackedTransportCloser) wrap(conn net.Conn, err error) (net.Conn, error) {
	if err != nil || conn == nil {
		return conn, err
	}
	var tc *trackedConn
	tc = &trackedConn{
		Conn: conn,
		onClose: func() {
			t.mu.Lock()
			delete(t.conns, tc)
			t.mu.Unlock()
		},
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	if t.conns == nil {
		t.conns = make(map[*trackedConn]struct{})
	}
	t.conns[tc] = struct{}{}
	t.mu.Unlock()
	return tc, nil
}

func (t *trackedTransportCloser) Close() error {
	t.mu.Lock()
	t.closed = true
	conns := t.conns
	t.conns = nil
	t.mu.Unlock()
	for tc := range conns {
		_ = tc.Conn.Close()
	}
	if t.closeIdle != nil {
		t.closeIdle()
	}
	return nil
}

func (t *trackedTransportCloser) CloseIdleConnections() {
	if t.closeIdle != nil {
		t.closeIdle()
	}
}

// NewTransport constructs an HTTP/1.1, HTTP/2, or HTTP/3 RoundTripper matching
// opts. For HTTP/2, golang.org/x/net/http2.Transport is used directly so
// *utls.UConn, *tls.RealityUConn, *utls.Conn, and plaintext h2c connections work
// without stdlib *crypto/tls.Conn type assertions.
func NewTransport(opts TransportOptions) http.RoundTripper {
	if isSingleALPN(opts.ALPN, "h3") {
		ka := opts.KeepAlivePeriod
		if ka == 0 {
			ka = DefaultH3KeepAlivePeriod
		} else if ka < 0 {
			ka = 0
		}
		return &http3.Transport{
			QUICConfig: &quic.Config{
				MaxIncomingStreams: -1,
				KeepAlivePeriod:    ka,
				MaxIdleTimeout:     ConnIdleTimeout,
			},
			Dial: func(ctx context.Context, _ string, _ *utls.Config, cfg *quic.Config) (quic.EarlyConnection, error) {
				return opts.DialQUIC(ctx, cfg)
			},
		}
	}

	var dial func(ctx context.Context) (net.Conn, error) = opts.DialTLS
	if !opts.UseTLS || dial == nil {
		dial = opts.DialRaw
	}

	if isSingleALPN(opts.ALPN, "http/1.1") {
		tc := &trackedTransportCloser{}
		dialCtx := func(ctx context.Context, _, _ string) (net.Conn, error) {
			return tc.wrap(dial(ctx))
		}
		tr := &http.Transport{
			DialContext:       dialCtx,
			DialTLSContext:    dialCtx,
			IdleConnTimeout:   ConnIdleTimeout,
			ForceAttemptHTTP2: false,
		}
		tc.RoundTripper = tr
		tc.closeIdle = tr.CloseIdleConnections
		return tc
	}

	ka := opts.KeepAlivePeriod
	if ka == 0 {
		ka = DefaultH2KeepAlivePeriod
	} else if ka < 0 {
		ka = 0
	}
	tc := &trackedTransportCloser{}
	tr := &http2.Transport{
		AllowHTTP:       !opts.UseTLS,
		IdleConnTimeout: ConnIdleTimeout,
		ReadIdleTimeout: ka,
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			return tc.wrap(dial(ctx))
		},
	}
	tc.RoundTripper = tr
	tc.closeIdle = tr.CloseIdleConnections
	return tc
}

func isSingleALPN(alpn []string, want string) bool {
	return len(alpn) == 1 && strings.EqualFold(strings.TrimSpace(alpn[0]), want)
}

// PacketUpWriter batches uplink bytes for XHTTP packet-up mode into sequenced
// POST requests bounded by scMaxEachPostBytes and paced by scMinPostsIntervalMs.
type PacketUpWriter struct {
	ctx                context.Context
	cancel             context.CancelFunc
	cfg                *Config
	scMaxEachPostBytes int
	scMinPostsInterval Range
	sessionID          string
	transport          http.RoundTripper

	needBodyTrace bool
	tracedCtx     context.Context
	wroteReq      atomic.Bool
	staleInFlight bool
	inflightWG    sync.WaitGroup

	mu          sync.Mutex
	cond        sync.Cond
	sendMu      sync.Mutex
	buf         []byte
	sendBuf     []byte
	timer       *time.Timer
	timerArmed  bool
	timerTarget time.Time
	lastPost    time.Time
	seq         uint64
	flushing    bool
	closed      bool
	aborted     bool
	flushErr    error
}

func newPacketUpWriter(ctx context.Context, cancel context.CancelFunc, cfg *Config, maxPost int, interval Range, sessionID string, rt http.RoundTripper) *PacketUpWriter {
	if maxPost < 1 {
		maxPost = 1
	}
	w := &PacketUpWriter{
		ctx:                ctx,
		cancel:             cancel,
		cfg:                cfg,
		scMaxEachPostBytes: maxPost,
		scMinPostsInterval: interval,
		sessionID:          sessionID,
		transport:          rt,
	}
	w.cond.L = &w.mu
	dp := cfg.uplinkPlacement
	if !cfg.prepared {
		dp = cfg.GetNormalizedUplinkDataPlacement()
	}
	if dp == PlacementBody || dp == PlacementAuto || dp == "" {
		w.needBodyTrace = true
		trace := &httptrace.ClientTrace{
			WroteRequest: func(httptrace.WroteRequestInfo) {
				w.wroteReq.Store(true)
			},
		}
		w.tracedCtx = httptrace.WithClientTrace(ctx, trace)
	}
	return w
}

func (w *PacketUpWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed || w.aborted {
		return 0, io.ErrClosedPipe
	}
	if w.flushErr != nil {
		return 0, w.flushErr
	}

	remaining := p
	for len(remaining) > 0 {
		space := w.scMaxEachPostBytes - len(w.buf)
		if space > 0 {
			n := min(len(remaining), space)
			w.buf = append(w.buf, remaining[:n]...)
			remaining = remaining[n:]
		}
		if len(w.buf) >= w.scMaxEachPostBytes {
			// Wait for any in-flight flush, then flush immediately once the
			// minimum inter-post interval has elapsed.
			for w.flushing && !w.closed && !w.aborted && w.flushErr == nil {
				w.cond.Wait()
			}
			if w.closed || w.aborted {
				return len(p) - len(remaining), io.ErrClosedPipe
			}
			if w.flushErr != nil {
				return len(p) - len(remaining), w.flushErr
			}
			if len(w.buf) < w.scMaxEachPostBytes {
				continue
			}
			if delay := w.nextPostDelayLocked(true); delay <= 0 {
				w.flushLocked()
				if w.closed || w.aborted {
					return len(p) - len(remaining), io.ErrClosedPipe
				}
				if w.flushErr != nil {
					return len(p) - len(remaining), w.flushErr
				}
			} else {
				w.scheduleTimerLocked(delay)
				w.cond.Wait()
				if w.closed || w.aborted {
					return len(p) - len(remaining), io.ErrClosedPipe
				}
				if w.flushErr != nil {
					return len(p) - len(remaining), w.flushErr
				}
			}
		} else if !w.timerArmed {
			w.scheduleTimerLocked(w.nextPostDelayLocked(false))
		}
	}
	return len(p), nil
}

func (w *PacketUpWriter) nextPostDelayLocked(full bool) time.Duration {
	interval := time.Duration(w.scMinPostsInterval.Rand()) * time.Millisecond
	if w.lastPost.IsZero() {
		if full {
			return 0
		}
		return interval
	}
	elapsed := time.Since(w.lastPost)
	if elapsed >= interval {
		return 0
	}
	return interval - elapsed
}

func (w *PacketUpWriter) scheduleTimerLocked(d time.Duration) {
	if w.timerArmed {
		return
	}
	if d < 0 {
		d = 0
	}
	w.timerTarget = time.Now().Add(d)
	w.timerArmed = true
	if w.timer == nil {
		w.timer = time.AfterFunc(d, w.onFlushTimer)
	} else {
		w.timer.Reset(d)
	}
}

func (w *PacketUpWriter) onFlushTimer() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.timerArmed || w.closed || w.aborted {
		return
	}
	if rem := time.Until(w.timerTarget); rem > 0 {
		w.timer.Reset(rem)
		return
	}
	w.timerArmed = false
	if w.flushErr != nil || len(w.buf) == 0 || w.flushing {
		w.cond.Broadcast()
		return
	}
	w.flushLocked()
}

// flushLocked swaps buf with sendBuf, releases w.mu during RoundTrip, then
// re-acquires w.mu and broadcasts to waiting Writers.
func (w *PacketUpWriter) flushLocked() {
	w.timerArmed = false
	if w.timer != nil {
		w.timer.Stop()
	}
	if len(w.buf) == 0 || w.flushErr != nil || w.aborted {
		w.cond.Broadcast()
		return
	}
	payload := w.buf
	w.buf = w.sendBuf[:0]
	w.sendBuf = nil
	seq := w.seq
	w.seq++
	w.flushing = true
	w.lastPost = time.Now()
	w.inflightWG.Add(1)
	w.mu.Unlock()

	recyclable, err := w.sendPacket(w.ctx, seq, payload)
	w.inflightWG.Done()

	w.mu.Lock()
	if recyclable {
		w.sendBuf = payload[:0]
	}
	w.flushing = false
	if err != nil && w.flushErr == nil {
		w.flushErr = err
	}
	if len(w.buf) > 0 && w.flushErr == nil && !w.closed && !w.aborted && !w.timerArmed {
		w.scheduleTimerLocked(w.nextPostDelayLocked(len(w.buf) >= w.scMaxEachPostBytes))
	}
	w.cond.Broadcast()
}

func (w *PacketUpWriter) sendPacket(ctx context.Context, seq uint64, data []byte) (bool, error) {
	w.sendMu.Lock()
	defer w.sendMu.Unlock()

	reqCtx := ctx
	var checkWrote func() bool
	if w.needBodyTrace && ctx == w.ctx && !w.staleInFlight {
		w.wroteReq.Store(false)
		reqCtx = w.tracedCtx
		checkWrote = func() bool {
			ok := w.wroteReq.Load()
			if !ok {
				w.staleInFlight = true
			}
			return ok
		}
	} else if w.needBodyTrace {
		var wroteReq atomic.Bool
		trace := &httptrace.ClientTrace{
			WroteRequest: func(httptrace.WroteRequestInfo) {
				wroteReq.Store(true)
			},
		}
		reqCtx = httptrace.WithClientTrace(ctx, trace)
		checkWrote = wroteReq.Load
	} else {
		checkWrote = func() bool { return true }
	}

	req, err := w.cfg.newRequest(reqCtx, w.cfg.method, nil)
	if err != nil {
		return true, err
	}
	if err := w.cfg.FillPacketRequest(req, w.sessionID, strconv.FormatUint(seq, 10), data); err != nil {
		return true, err
	}
	if w.cfg.formattedHost != "" {
		req.Host = w.cfg.formattedHost
	}

	resp, err := w.transport.RoundTrip(req)
	if err != nil {
		return checkWrote(), err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDiscardRespBytes))
	if resp.StatusCode != http.StatusOK {
		return checkWrote(), fmt.Errorf("xhttp packet-up bad status: %s", resp.Status)
	}
	return checkWrote(), nil
}

func (w *PacketUpWriter) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	w.timerArmed = false
	if w.timer != nil {
		w.timer.Stop()
	}
	pending := w.buf
	w.buf = nil
	alreadyErr := w.flushErr
	w.cond.Broadcast()

	if (len(pending) > 0 || w.flushing) && alreadyErr == nil && !w.aborted && w.ctx.Err() == nil {
		deadline := time.Now().Add(time.Second)
		if w.flushing {
			stopWait := time.AfterFunc(time.Second, func() {
				w.mu.Lock()
				w.cond.Broadcast()
				w.mu.Unlock()
			})
			for w.flushing && !w.aborted && time.Now().Before(deadline) {
				w.cond.Wait()
			}
			stopWait.Stop()
		}
		inFlight := w.flushing
		seq := w.seq
		if len(pending) > 0 {
			w.seq++
		}
		finalErr := w.flushErr
		if len(pending) > 0 && !inFlight && finalErr == nil && !w.aborted && w.ctx.Err() == nil {
			rem := time.Until(deadline)
			if rem > 0 {
				w.inflightWG.Add(1)
				w.mu.Unlock()
				flushCtx, flushCancel := context.WithTimeout(w.ctx, rem)
				_, _ = w.sendPacket(flushCtx, seq, pending)
				flushCancel()
				w.inflightWG.Done()
			} else {
				w.mu.Unlock()
			}
		} else {
			w.mu.Unlock()
		}
	} else {
		w.mu.Unlock()
	}

	w.cancel()
	return nil
}

// Client manages XHTTP dialing, session ID generation, and optional XMUX reuse
// pools for uplink and split downlink transports.
type Client struct {
	ctx                   context.Context
	cancel                context.CancelFunc
	mode                  string
	cfg                   *Config
	scMaxEachPostBytes    Range
	scMinPostsInterval    Range
	generateSessionID     func() string
	makeTransport         TransportMaker
	makeDownloadTransport TransportMaker
	uploadManager         *ReuseManager
	downloadManager       *ReuseManager
}

// NewClient validates cfg and builds an XHTTP Client.
func NewClient(cfg *Config, makeTransport, makeDownloadTransport TransportMaker, hasReality bool) (*Client, error) {
	if cfg == nil {
		return nil, errors.New("xhttp: nil config")
	}
	if err := cfg.prepare(); err != nil {
		return nil, err
	}
	if cfg.DownloadConfig != nil {
		if err := cfg.DownloadConfig.prepare(); err != nil {
			return nil, fmt.Errorf("xhttp download config: %w", err)
		}
	}
	mode := cfg.EffectiveMode(hasReality)
	switch mode {
	case ModeStreamOne, ModeStreamUp, ModePacketUp:
	default:
		return nil, fmt.Errorf("xhttp: unsupported mode %q", mode)
	}
	if mode == ModeStreamOne && (cfg.DownloadConfig != nil || makeDownloadTransport != nil) {
		return nil, errors.New(`xhttp: mode "stream-one" cannot be used with downloadSettings`)
	}
	if cfg.DownloadConfig != nil && makeDownloadTransport == nil {
		return nil, errors.New("xhttp: downloadSettings requires a download transport maker")
	}
	genSessionID, err := cfg.GetGenerateSessionID()
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		ctx:                   ctx,
		cancel:                cancel,
		mode:                  mode,
		cfg:                   cfg,
		scMaxEachPostBytes:    cfg.scMaxEachPostBytes,
		scMinPostsInterval:    cfg.scMinPostsInterval,
		generateSessionID:     genSessionID,
		makeTransport:         makeTransport,
		makeDownloadTransport: makeDownloadTransport,
	}
	if cfg.ReuseConfig != nil {
		c.uploadManager, err = NewReuseManager(cfg.ReuseConfig, makeTransport)
		if err != nil {
			cancel()
			return nil, err
		}
		c.makeTransport = c.uploadManager.GetTransport
	}
	if cfg.DownloadConfig != nil && cfg.DownloadConfig.ReuseConfig != nil {
		c.downloadManager, err = NewReuseManager(cfg.DownloadConfig.ReuseConfig, makeDownloadTransport)
		if err != nil {
			cancel()
			_ = c.uploadManager.Close()
			return nil, err
		}
		c.makeDownloadTransport = c.downloadManager.GetTransport
	}
	return c, nil
}

func (c *Client) Mode() string { return c.mode }

func (c *Client) Close() error {
	c.cancel()
	var errs []error
	if c.uploadManager != nil {
		if err := c.uploadManager.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if c.downloadManager != nil {
		if err := c.downloadManager.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (c *Client) getTransports() (uploadRT, downloadRT http.RoundTripper) {
	uploadRT = c.makeTransport()
	if c.makeDownloadTransport != nil {
		downloadRT = c.makeDownloadTransport()
	} else {
		downloadRT = onlyRoundTripper{uploadRT}
	}
	return uploadRT, downloadRT
}

func (c *Client) Dial(ctx context.Context) (net.Conn, error) {
	switch c.mode {
	case ModeStreamOne:
		return c.DialStreamOne(ctx)
	case ModeStreamUp:
		return c.DialStreamUp(ctx)
	case ModePacketUp:
		return c.DialPacketUp(ctx)
	default:
		return nil, fmt.Errorf("xhttp: unsupported mode %q", c.mode)
	}
}

type gotConnSignal struct {
	ch   chan bool
	once sync.Once
	conn *Conn
}

func newGotConnSignal(conn *Conn) *gotConnSignal {
	return &gotConnSignal{
		ch:   make(chan bool, 1),
		conn: conn,
	}
}

func (g *gotConnSignal) signal(ok bool, nc net.Conn) {
	if nc != nil && g.conn != nil {
		g.conn.setAddrs(nc.LocalAddr(), nc.RemoteAddr())
	}
	g.once.Do(func() {
		g.ch <- ok
	})
}

func (g *gotConnSignal) trace(ctx context.Context) context.Context {
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			g.signal(true, info.Conn)
		},
	})
}

func closeAfterWG(wg *sync.WaitGroup, rt http.RoundTripper) {
	if rt == nil {
		return
	}
	if _, shared := rt.(onlyRoundTripper); shared {
		return
	}
	go func() {
		wg.Wait()
		closeTransport(rt)
	}()
}

func (c *Client) DialStreamOne(ctx context.Context) (net.Conn, error) {
	uploadRT := c.makeTransport()
	pr, pw := io.Pipe()
	conn := &Conn{writer: pw}
	sig := newGotConnSignal(conn)

	reqCtx, reqCancel := context.WithCancel(c.ctx)
	var stop func() bool
	var stopped bool
	if ctx.Done() != nil {
		stop = context.AfterFunc(ctx, reqCancel)
	}
	defer func() {
		if stop != nil && !stopped {
			stop()
		}
	}()

	req, err := c.cfg.newRequest(sig.trace(reqCtx), c.cfg.method, pr)
	if err != nil {
		reqCancel()
		_ = pr.Close()
		_ = pw.Close()
		closeTransport(uploadRT)
		return nil, err
	}
	if c.cfg.formattedHost != "" {
		req.Host = c.cfg.formattedHost
	}
	if err := c.cfg.FillStreamRequest(req, ""); err != nil {
		reqCancel()
		_ = pr.Close()
		_ = pw.Close()
		closeTransport(uploadRT)
		return nil, err
	}

	var wg sync.WaitGroup
	wg.Add(1)
	wrc := NewWaitReadCloser()
	go func() {
		defer wg.Done()
		resp, rerr := uploadRT.RoundTrip(req)
		if rerr != nil {
			_ = pr.CloseWithError(rerr)
			wrc.CloseWithError(rerr)
			sig.signal(false, nil)
			return
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			statusErr := fmt.Errorf("xhttp stream-one bad status: %s", resp.Status)
			_ = pr.CloseWithError(statusErr)
			wrc.CloseWithError(statusErr)
			sig.signal(false, nil)
			return
		}
		sig.signal(true, nil)
		wrc.Set(resp.Body)
	}()

	if !<-sig.ch {
		reqCancel()
		_ = pr.Close()
		_ = pw.Close()
		closeAfterWG(&wg, uploadRT)
		_, err = wrc.Read(nil)
		return nil, err
	}
	if stop != nil {
		ok := stop()
		stopped = true
		if !ok {
			reqCancel()
			_ = pr.Close()
			_ = pw.Close()
			_ = wrc.Close()
			closeAfterWG(&wg, uploadRT)
			return nil, ctx.Err()
		}
	}

	conn.reader = wrc
	conn.onClose = func() {
		reqCancel()
		_ = pr.Close()
		closeAfterWG(&wg, uploadRT)
	}
	return conn, nil
}

func (c *Client) startDownload(ctx context.Context, downloadCfg *Config, downloadRT http.RoundTripper, sessionID string, conn *Conn, wg *sync.WaitGroup) (*WaitReadCloser, context.Context, context.CancelFunc, error) {
	sig := newGotConnSignal(conn)
	reqCtx, reqCancel := context.WithCancel(c.ctx)
	var stop func() bool
	var stopped bool
	if ctx.Done() != nil {
		stop = context.AfterFunc(ctx, reqCancel)
	}
	defer func() {
		if stop != nil && !stopped {
			stop()
		}
	}()

	downloadReq, err := downloadCfg.newRequest(sig.trace(reqCtx), http.MethodGet, nil)
	if err != nil {
		reqCancel()
		return nil, nil, nil, err
	}
	if err := downloadCfg.FillDownloadRequest(downloadReq, sessionID); err != nil {
		reqCancel()
		return nil, nil, nil, err
	}
	if downloadCfg.formattedHost != "" {
		downloadReq.Host = downloadCfg.formattedHost
	}

	wg.Add(1)
	wrc := NewWaitReadCloser()
	go func() {
		defer wg.Done()
		resp, rerr := downloadRT.RoundTrip(downloadReq)
		if rerr != nil {
			wrc.CloseWithError(rerr)
			sig.signal(false, nil)
			return
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			wrc.CloseWithError(fmt.Errorf("xhttp %s download bad status: %s", c.mode, resp.Status))
			sig.signal(false, nil)
			return
		}
		sig.signal(true, nil)
		wrc.Set(resp.Body)
	}()

	if !<-sig.ch {
		reqCancel()
		_, err = wrc.Read(nil)
		return nil, nil, nil, err
	}
	if stop != nil {
		ok := stop()
		stopped = true
		if !ok {
			reqCancel()
			_ = wrc.Close()
			return nil, nil, nil, ctx.Err()
		}
	}
	return wrc, reqCtx, reqCancel, nil
}

func (c *Client) DialStreamUp(ctx context.Context) (net.Conn, error) {
	uploadRT, downloadRT := c.getTransports()
	downloadCfg := c.cfg
	if c.cfg.DownloadConfig != nil {
		downloadCfg = c.cfg.DownloadConfig
	}
	sessionID := c.generateSessionID()
	pr, pw := io.Pipe()
	conn := &Conn{writer: pw}

	var wg sync.WaitGroup
	wrc, reqCtx, reqCancel, err := c.startDownload(ctx, downloadCfg, downloadRT, sessionID, conn, &wg)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		closeAfterWG(&wg, downloadRT)
		closeAfterWG(&wg, uploadRT)
		return nil, err
	}

	uploadReq, err := c.cfg.newRequest(reqCtx, c.cfg.method, pr)
	if err != nil {
		reqCancel()
		_ = pr.Close()
		_ = pw.Close()
		_ = wrc.Close()
		closeAfterWG(&wg, downloadRT)
		closeAfterWG(&wg, uploadRT)
		return nil, err
	}
	if err := c.cfg.FillStreamRequest(uploadReq, sessionID); err != nil {
		reqCancel()
		_ = pr.Close()
		_ = pw.Close()
		_ = wrc.Close()
		closeAfterWG(&wg, downloadRT)
		closeAfterWG(&wg, uploadRT)
		return nil, err
	}
	if c.cfg.formattedHost != "" {
		uploadReq.Host = c.cfg.formattedHost
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		resp, rerr := uploadRT.RoundTrip(uploadReq)
		if rerr != nil {
			_ = pr.CloseWithError(rerr)
			return
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDiscardRespBytes))
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = pr.CloseWithError(fmt.Errorf("xhttp stream-up upload bad status: %s", resp.Status))
		}
	}()

	conn.reader = wrc
	conn.onClose = func() {
		reqCancel()
		_ = pr.Close()
		closeAfterWG(&wg, uploadRT)
		closeAfterWG(&wg, downloadRT)
	}
	return conn, nil
}

func (c *Client) DialPacketUp(ctx context.Context) (net.Conn, error) {
	uploadRT, downloadRT := c.getTransports()
	downloadCfg := c.cfg
	if c.cfg.DownloadConfig != nil {
		downloadCfg = c.cfg.DownloadConfig
	}
	sessionID := c.generateSessionID()
	conn := &Conn{}

	var wg sync.WaitGroup
	wrc, reqCtx, reqCancel, err := c.startDownload(ctx, downloadCfg, downloadRT, sessionID, conn, &wg)
	if err != nil {
		closeAfterWG(&wg, downloadRT)
		closeAfterWG(&wg, uploadRT)
		return nil, err
	}

	writerCtx, writerCancel := context.WithCancel(reqCtx)
	writer := newPacketUpWriter(
		writerCtx,
		writerCancel,
		c.cfg,
		c.scMaxEachPostBytes.Rand(),
		c.scMinPostsInterval,
		sessionID,
		uploadRT,
	)
	conn.writer = writer
	conn.reader = wrc
	conn.onClose = func() {
		writer.mu.Lock()
		writer.aborted = true
		writer.timerArmed = false
		if writer.timer != nil {
			writer.timer.Stop()
		}
		writer.cond.Broadcast()
		writer.mu.Unlock()
		writerCancel()
		reqCancel()
		go func() {
			wg.Wait()
			writer.inflightWG.Wait()
			closeTransport(uploadRT)
			if _, shared := downloadRT.(onlyRoundTripper); !shared && downloadRT != nil {
				closeTransport(downloadRT)
			}
		}()
	}
	return conn, nil
}
