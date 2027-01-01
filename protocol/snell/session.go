package snell

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
)

const (
	reusePoolMaxSize         = 10
	reusePoolMaxDraining     = 32
	MaxReusePoolIdle         = 1024
	reusePoolMaxIdleAge      = 180 * time.Second
	reusePoolExpireInterval  = 20 * time.Second
	reuseWarmDialTimeout     = 10 * time.Second
	reuseWaitingDiscardLimit = 0x80001
	maxCoalescePayload       = 4096
)

var (
	reuseDrainTimeout     = 10 * time.Second
	errDrainLimitExceeded = errors.New("snell: server sent too much data after client EOF")
)

type snellSession struct {
	conn net.Conn
	r    recordReader
	w    recordWriter

	rMu          sync.Mutex
	rBuf         []byte
	replyRead    bool
	replyErrSeen atomic.Bool

	wMu sync.Mutex

	closed atomic.Bool
}

func newSnellSession(conn net.Conn, version int, psk []byte, mode V6Mode, profile *v6Profile) *snellSession {
	var r recordReader
	var w recordWriter
	if version == Version6 {
		switch mode {
		case V6ModeUnsafeRaw:
			r = newV6RawReader(conn)
			w = &v6RawWriter{upstream: conn}
		case V6ModeUnshaped:
			r = newV6UnshapedReader(conn, psk)
			w = newV6UnshapedWriter(conn, psk)
		default:
			r = newV6ShapedReader(conn, psk, profile)
			w = newV6ShapedWriter(conn, psk, profile)
		}
	} else {
		r = newV4RecordReader(conn, psk)
		w = newV4RecordWriter(conn, psk)
	}
	return &snellSession{
		conn: conn,
		r:    r,
		w:    w,
	}
}

func (s *snellSession) close() error {
	if s.closed.Swap(true) {
		return nil
	}
	_ = s.conn.SetDeadline(time.Now())
	err := s.conn.Close()
	if s.rMu.TryLock() {
		s.rBuf = nil
		s.r.release()
		s.rMu.Unlock()
	}
	return err
}

func (s *snellSession) resetForReuse() error {
	if s.closed.Load() {
		return net.ErrClosed
	}
	if err := s.conn.SetDeadline(time.Time{}); err != nil {
		return err
	}
	s.rMu.Lock()
	s.replyRead = false
	s.rBuf = nil
	s.r.releaseForReuse()
	s.rMu.Unlock()
	return nil
}

func (s *snellSession) drainToEOF(limit int, deadline time.Time) error {
	if err := s.conn.SetWriteDeadline(time.Time{}); err != nil {
		return err
	}
	if err := s.conn.SetReadDeadline(deadline); err != nil {
		return err
	}
	if !s.lockRead() {
		return net.ErrClosed
	}
	if s.replyErrSeen.Load() {
		s.unlockRead()
		return errUnexpectedReply
	}
	if !s.replyRead {
		if err := s.readReplyLocked(); err != nil {
			s.unlockRead()
			return err
		}
	}
	discarded := len(s.rBuf)
	s.rBuf = nil
	s.r.releaseLargeBuf()
	if discarded >= limit {
		s.unlockRead()
		return errDrainLimitExceeded
	}
	for {
		rec, err := s.r.readRecord()
		if errors.Is(err, errZeroChunk) {
			s.replyRead = false
			s.rBuf = nil
			s.r.releaseForReuse()
			break
		}
		if err != nil {
			s.unlockRead()
			return err
		}
		discarded += len(rec)
		s.r.releaseLargeBuf()
		if discarded >= limit {
			s.unlockRead()
			return errDrainLimitExceeded
		}
	}
	s.unlockRead()
	return s.conn.SetDeadline(time.Time{})
}

// lockRead acquires rMu unless the session is already closed. Callers must
// always pair a true return with unlockRead().
func (s *snellSession) lockRead() bool {
	if s.closed.Load() {
		return false
	}
	s.rMu.Lock()
	if s.closed.Load() {
		s.rBuf = nil
		s.r.release()
		s.rMu.Unlock()
		return false
	}
	return true
}

func (s *snellSession) unlockRead() {
	if s.closed.Load() {
		s.rBuf = nil
		s.r.release()
	}
	s.rMu.Unlock()
	if s.closed.Load() {
		s.rMu.Lock()
		s.rBuf = nil
		s.r.release()
		s.rMu.Unlock()
	}
}

func connectHeaderLen(userKey []byte, host string) int {
	return 3 + len(userKey) + 1 + len(host) + 2
}

func encodeConnectHeader(dst []byte, cmd byte, userKey []byte, host string, port uint16) int {
	off := 0
	dst[off] = RequestVersion
	dst[off+1] = cmd
	dst[off+2] = byte(len(userKey))
	off += 3
	off += copy(dst[off:], userKey)
	dst[off] = byte(len(host))
	off++
	off += copy(dst[off:], host)
	binary.BigEndian.PutUint16(dst[off:off+2], port)
	off += 2
	return off
}

func (s *snellSession) writeConnectLocked(cmd byte, userKey []byte, host string, port uint16) error {
	hdrLen := connectHeaderLen(userKey, host)
	pooled := pool.GetBuffer(hdrLen)
	defer pool.PutBuffer(pooled)
	off := encodeConnectHeader(pooled[:hdrLen], cmd, userKey, host, port)
	return s.w.writeStream(pooled[:off])
}

func (s *snellSession) writeConnectWithPayloadLocked(cmd byte, userKey []byte, host string, port uint16, reqSent *atomic.Bool, p []byte) error {
	hdrLen := connectHeaderLen(userKey, host)
	chunk := min(len(p), maxCoalescePayload)
	pooled := pool.GetBuffer(hdrLen + chunk)
	out := pooled[:hdrLen+chunk]
	encodeConnectHeader(out[:hdrLen], cmd, userKey, host, port)
	copy(out[hdrLen:], p[:chunk])
	err := s.w.writeStream(out)
	pool.PutBuffer(pooled)
	if err != nil {
		return err
	}
	// Mark reqSent immediately once the first record containing the connect
	// header has been sent so a failure on the remainder never emits a second
	// connect header mid-stream.
	if reqSent != nil {
		reqSent.Store(true)
	}
	if chunk < len(p) {
		return s.w.writeStream(p[chunk:])
	}
	return nil
}

func (s *snellSession) writeUDPRequest(userKey []byte) error {
	n := 3 + len(userKey)
	pooled := pool.GetBuffer(n)
	defer pool.PutBuffer(pooled)
	buf := pooled[:n]
	buf[0] = RequestVersion
	buf[1] = CommandUDP
	buf[2] = byte(len(userKey))
	copy(buf[3:], userKey)
	return s.writeStream(buf)
}

func (s *snellSession) writeStream(p []byte) error {
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if s.closed.Load() {
		return net.ErrClosed
	}
	return s.w.writeStream(p)
}

func (s *snellSession) writeStreamOrConnectChecked(closed, writeClosed, reqSent *atomic.Bool, cmd byte, userKey []byte, host string, port uint16, p []byte) (attempted bool, err error) {
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if s.closed.Load() || (closed != nil && closed.Load()) || writeClosed.Load() {
		return false, net.ErrClosed
	}
	if len(p) == 0 {
		return false, nil
	}
	if reqSent != nil && !reqSent.Load() {
		return true, s.writeConnectWithPayloadLocked(cmd, userKey, host, port, reqSent, p)
	}
	return true, s.w.writeStream(p)
}

func (s *snellSession) writeConnectOnlyChecked(closed, writeClosed, reqSent *atomic.Bool, cmd byte, userKey []byte, host string, port uint16) (attempted bool, err error) {
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if reqSent != nil && reqSent.Load() {
		return false, nil
	}
	if s.closed.Load() || (closed != nil && closed.Load()) || writeClosed.Load() {
		return false, net.ErrClosed
	}
	err = s.writeConnectLocked(cmd, userKey, host, port)
	if err == nil && reqSent != nil {
		reqSent.Store(true)
	}
	return true, err
}

func (s *snellSession) closeWriteWithConnect(writeClosed, reqSent *atomic.Bool, cmd byte, userKey []byte, host string, port uint16) error {
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if writeClosed != nil {
		writeClosed.Store(true)
	}
	if s.closed.Load() {
		return net.ErrClosed
	}
	if reqSent != nil && !reqSent.Load() {
		if err := s.writeConnectLocked(cmd, userKey, host, port); err != nil {
			return err
		}
		reqSent.Store(true)
	}
	return s.w.writeZeroChunk()
}

func (s *snellSession) closeWrite(writeClosed *atomic.Bool) error {
	return s.closeWriteWithConnect(writeClosed, nil, 0, nil, "", 0)
}

func (s *snellSession) writePacket(p []byte) error {
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if s.closed.Load() {
		return net.ErrClosed
	}
	return s.w.writePacket(p)
}

func (s *snellSession) readReplyByteLocked() (byte, error) {
	for len(s.rBuf) == 0 {
		rec, err := s.r.readRecord()
		if err != nil {
			return 0, err
		}
		s.rBuf = rec
	}
	b := s.rBuf[0]
	s.rBuf = s.rBuf[1:]
	return b, nil
}

func (s *snellSession) normalizeReplyErr(err error) error {
	s.rBuf = nil
	if errors.Is(err, errZeroChunk) || errors.Is(err, io.EOF) {
		s.replyErrSeen.Store(true)
		return io.ErrUnexpectedEOF
	}
	return err
}

func (s *snellSession) readReplyLocked() error {
	if s.replyErrSeen.Load() {
		return errUnexpectedReply
	}
	if s.replyRead {
		return nil
	}
	opcode, err := s.readReplyByteLocked()
	if err != nil {
		return s.normalizeReplyErr(err)
	}
	switch opcode {
	case ReplyTunnel:
		s.replyRead = true
		return nil
	case ReplyError:
		s.replyErrSeen.Store(true)
		code, err := s.readReplyByteLocked()
		if err != nil {
			return s.normalizeReplyErr(err)
		}
		msgLen, err := s.readReplyByteLocked()
		if err != nil {
			return s.normalizeReplyErr(err)
		}
		var msgBuf [255]byte
		msg := msgBuf[:msgLen]
		read := 0
		for read < int(msgLen) {
			if len(s.rBuf) == 0 {
				next, err := s.r.readRecord()
				if err != nil {
					return s.normalizeReplyErr(err)
				}
				s.rBuf = next
			}
			n := copy(msg[read:], s.rBuf)
			s.rBuf = s.rBuf[n:]
			read += n
		}
		s.rBuf = nil
		return fmt.Errorf("snell: server error %d: %s", code, string(msg))
	default:
		s.replyErrSeen.Store(true)
		s.rBuf = nil
		return fmt.Errorf("%w: 0x%02x", errUnexpectedReply, opcode)
	}
}

func (s *snellSession) readReply() error {
	if !s.lockRead() {
		return net.ErrClosed
	}
	defer s.unlockRead()
	return s.readReplyLocked()
}

func (s *snellSession) readStream(b []byte) (n int, err error) {
	if !s.lockRead() {
		return 0, net.ErrClosed
	}
	defer s.unlockRead()
	if err = s.readReplyLocked(); err != nil {
		return 0, err
	}
	for len(s.rBuf) == 0 {
		rec, rerr := s.r.readRecord()
		if rerr != nil {
			return 0, rerr
		}
		s.rBuf = rec
	}
	n = copy(b, s.rBuf)
	s.rBuf = s.rBuf[n:]
	if len(s.rBuf) == 0 {
		s.rBuf = nil
		s.r.releaseLargeBuf()
	}
	return n, nil
}

// --- non-reuse TCP conn ---

type streamConn struct {
	s              *snellSession
	userKey        []byte
	host           string
	port           uint16
	reqSent        atomic.Bool
	peerEOF        atomic.Bool
	writeClosed    atomic.Bool
	closeWriteOnce sync.Once
	closeWriteErr  error
	closeOnce      sync.Once
	closeErr       error
}

func (c *streamConn) Read(b []byte) (int, error) {
	if c.peerEOF.Load() {
		return 0, io.EOF
	}
	if !c.reqSent.Load() {
		if _, err := c.s.writeConnectOnlyChecked(nil, &c.writeClosed, &c.reqSent, CommandConnect, c.userKey, c.host, c.port); err != nil {
			return 0, err
		}
	}
	n, err := c.s.readStream(b)
	if errors.Is(err, errZeroChunk) || errors.Is(err, io.EOF) {
		c.peerEOF.Store(true)
		return n, io.EOF
	}
	return n, err
}

func (c *streamConn) Write(b []byte) (int, error) {
	if c.writeClosed.Load() || c.s.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(b) == 0 {
		return 0, nil
	}
	if _, err := c.s.writeStreamOrConnectChecked(nil, &c.writeClosed, &c.reqSent, CommandConnect, c.userKey, c.host, c.port, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *streamConn) CloseWrite() error {
	c.closeWriteOnce.Do(func() {
		c.closeWriteErr = c.s.closeWriteWithConnect(&c.writeClosed, &c.reqSent, CommandConnect, c.userKey, c.host, c.port)
		if ferr := netproxy.ForwardCloseWrite(c.s.conn); c.closeWriteErr == nil {
			c.closeWriteErr = ferr
		}
	})
	return c.closeWriteErr
}

func (c *streamConn) Close() error {
	c.closeOnce.Do(func() {
		c.writeClosed.Store(true)
		c.closeErr = c.s.close()
	})
	return c.closeErr
}

func (c *streamConn) LocalAddr() net.Addr                { return c.s.conn.LocalAddr() }
func (c *streamConn) RemoteAddr() net.Addr               { return c.s.conn.RemoteAddr() }
func (c *streamConn) SetDeadline(t time.Time) error      { return c.s.conn.SetDeadline(t) }
func (c *streamConn) SetReadDeadline(t time.Time) error  { return c.s.conn.SetReadDeadline(t) }
func (c *streamConn) SetWriteDeadline(t time.Time) error { return c.s.conn.SetWriteDeadline(t) }

// --- reuse session pool & conn ---

type poolEntry struct {
	session  *snellSession
	idleFrom time.Time
}

type sessionPool struct {
	mu          sync.Mutex
	maxSize     int
	closed      bool
	gen         uint64
	entries     []poolEntry
	draining    map[*snellSession]struct{}
	ctx         context.Context
	cancel      context.CancelFunc
	ticking     bool
	warming     bool
	disableWarm bool
}

func newSessionPool(maxSize int) *sessionPool {
	if maxSize <= 0 {
		maxSize = reusePoolMaxSize
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &sessionPool{
		maxSize: maxSize,
		ctx:     ctx,
		cancel:  cancel,
	}
}

func (p *sessionPool) canAcceptReady(gen uint64) bool {
	now := time.Now()
	p.mu.Lock()
	if p.closed || p.gen != gen {
		p.mu.Unlock()
		return false
	}
	expired := p.pruneExpiredLocked(now)
	ok := len(p.entries) < p.maxSize
	p.mu.Unlock()
	closeAfterPoolOp(expired, nil, true)
	return ok
}

func (p *sessionPool) take() (*snellSession, uint64, bool) {
	var expired []*snellSession
	var chosen *snellSession
	var gen uint64
	var open bool

	p.mu.Lock()
	if !p.closed {
		open = true
		gen = p.gen
		if n := len(p.entries); n > 0 {
			now := time.Now()
			for n > 0 {
				n--
				e := p.entries[n]
				p.entries[n] = poolEntry{}
				p.entries = p.entries[:n]
				if now.Sub(e.idleFrom) > reusePoolMaxIdleAge || e.session.closed.Load() {
					expired = append(expired, e.session)
					continue
				}
				chosen = e.session
				break
			}
		}
	}
	p.mu.Unlock()

	for _, s := range expired {
		_ = s.close()
	}
	return chosen, gen, open
}

func (p *sessionPool) pruneExpiredLocked(now time.Time) []*snellSession {
	var expired []*snellSession
	dst := p.entries[:0]
	for _, e := range p.entries {
		if now.Sub(e.idleFrom) > reusePoolMaxIdleAge || e.session.closed.Load() {
			expired = append(expired, e.session)
			continue
		}
		dst = append(dst, e)
	}
	clear(p.entries[len(dst):])
	p.entries = dst
	return expired
}

func (p *sessionPool) insertReadyLocked(s *snellSession, now time.Time) (expired []*snellSession, keep bool) {
	expired = p.pruneExpiredLocked(now)
	if len(p.entries) < p.maxSize {
		p.entries = append(p.entries, poolEntry{session: s, idleFrom: now})
		keep = true
		if !p.ticking {
			p.ticking = true
			go p.expireLoop(p.gen, p.ctx.Done())
		}
	}
	return expired, keep
}

func closeAfterPoolOp(expired []*snellSession, s *snellSession, keep bool) {
	for _, ex := range expired {
		_ = ex.close()
	}
	if !keep && s != nil {
		_ = s.close()
	}
}

func (p *sessionPool) put(s *snellSession, gen uint64) {
	now := time.Now()
	var expired []*snellSession
	keep := false

	p.mu.Lock()
	if !p.closed && p.gen == gen && !s.closed.Load() {
		expired, keep = p.insertReadyLocked(s, now)
	}
	p.mu.Unlock()
	closeAfterPoolOp(expired, s, keep)
}

func (p *sessionPool) startDrain(s *snellSession, gen uint64, needCloseWrite bool) bool {
	now := time.Now()
	timeout := reuseDrainTimeout

	p.mu.Lock()
	if p.closed || p.gen != gen {
		p.mu.Unlock()
		return false
	}
	expired := p.pruneExpiredLocked(now)
	maxDraining := min(p.maxSize, reusePoolMaxDraining)
	if len(p.entries)+len(p.draining) >= p.maxSize || len(p.draining) >= maxDraining {
		p.mu.Unlock()
		closeAfterPoolOp(expired, nil, true)
		return false
	}
	if p.draining == nil {
		p.draining = make(map[*snellSession]struct{})
	}
	p.draining[s] = struct{}{}
	p.mu.Unlock()
	closeAfterPoolOp(expired, nil, true)
	go p.drainSession(s, needCloseWrite, timeout)
	return true
}

func (p *sessionPool) drainSession(s *snellSession, needCloseWrite bool, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	if needCloseWrite {
		if err := s.conn.SetWriteDeadline(deadline); err != nil {
			p.finishDrain(s, false)
			return
		}
		if err := s.closeWrite(nil); err != nil {
			p.finishDrain(s, false)
			return
		}
	}
	err := s.drainToEOF(reuseWaitingDiscardLimit, deadline)
	p.finishDrain(s, err == nil)
}

func (p *sessionPool) finishDrain(s *snellSession, ok bool) {
	now := time.Now()
	var expired []*snellSession
	keep := false

	p.mu.Lock()
	_, tracked := p.draining[s]
	delete(p.draining, s)
	if ok && tracked && !p.closed && !s.closed.Load() {
		expired, keep = p.insertReadyLocked(s, now)
	}
	p.mu.Unlock()
	closeAfterPoolOp(expired, s, keep)
}

// tryStartWarm atomically reports whether the pool is still open and, when the
// idle pool is empty on the matching generation, reserves the single-flight
// warm slot and returns the pool context for the background dial. Warm-hit
// replenishment (cold == false) is skipped when maxSize <= 1 to avoid churning
// TCP connections on every sequential request.
func (p *sessionPool) tryStartWarm(gen uint64, cold bool) (parentCtx context.Context, open bool) {
	now := time.Now()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, false
	}
	if p.gen != gen || p.warming || p.disableWarm || (!cold && p.maxSize <= 1) {
		p.mu.Unlock()
		return nil, true
	}
	var expired []*snellSession
	if len(p.entries) > 0 {
		expired = p.pruneExpiredLocked(now)
		if len(p.entries) > 0 {
			p.mu.Unlock()
			closeAfterPoolOp(expired, nil, true)
			return nil, true
		}
	}
	p.warming = true
	parentCtx = p.ctx
	p.mu.Unlock()
	closeAfterPoolOp(expired, nil, true)
	return parentCtx, true
}

func (p *sessionPool) finishWarm(s *snellSession, gen uint64) {
	var expired []*snellSession
	keep := false

	p.mu.Lock()
	if p.gen == gen {
		p.warming = false
	}
	if s != nil && !p.closed && p.gen == gen {
		expired, keep = p.insertReadyLocked(s, time.Now())
	}
	p.mu.Unlock()
	closeAfterPoolOp(expired, s, keep)
}

func (p *sessionPool) expireLoop(gen uint64, done <-chan struct{}) {
	ticker := time.NewTicker(reusePoolExpireInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			now := time.Now()
			p.mu.Lock()
			if p.closed || p.gen != gen {
				p.mu.Unlock()
				return
			}
			expired := p.pruneExpiredLocked(now)
			empty := len(p.entries) == 0
			if empty {
				p.ticking = false
			}
			p.mu.Unlock()
			for _, ex := range expired {
				_ = ex.close()
			}
			if empty {
				return
			}
		case <-done:
			return
		}
	}
}

func (p *sessionPool) collectDrainingLocked() []*snellSession {
	if len(p.draining) == 0 {
		return nil
	}
	list := make([]*snellSession, 0, len(p.draining))
	for s := range p.draining {
		list = append(list, s)
	}
	p.draining = nil
	return list
}

func (p *sessionPool) close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.ticking = false
	p.warming = false
	entries := p.entries
	p.entries = nil
	draining := p.collectDrainingLocked()
	cancel := p.cancel
	p.mu.Unlock()
	cancel()
	for _, e := range entries {
		_ = e.session.close()
	}
	for _, s := range draining {
		_ = s.close()
	}
}

func (p *sessionPool) reopen() {
	p.mu.Lock()
	p.gen++
	p.warming = false
	p.ticking = false
	p.closed = false
	entries := p.entries
	p.entries = nil
	draining := p.collectDrainingLocked()
	oldCancel := p.cancel
	p.ctx, p.cancel = context.WithCancel(context.Background())
	p.mu.Unlock()
	oldCancel()
	for _, e := range entries {
		_ = e.session.close()
	}
	for _, s := range draining {
		_ = s.close()
	}
}

type reuseConn struct {
	s       *snellSession
	pool    *sessionPool
	poolGen uint64
	userKey []byte
	host    string
	port    uint16

	stateMu        sync.Mutex
	active         int
	released       bool
	closedAtomic   atomic.Bool
	reqSent        atomic.Bool
	writeClosed    atomic.Bool
	peerEOF        atomic.Bool
	dirty          atomic.Bool
	closeWriteOnce sync.Once
	closeWriteErr  error
	closeOnce      sync.Once
	closeErr       error
}

func (c *reuseConn) enter() bool {
	c.stateMu.Lock()
	if c.closedAtomic.Load() {
		c.stateMu.Unlock()
		return false
	}
	c.active++
	c.stateMu.Unlock()
	return true
}

func (c *reuseConn) leaveAcquireRelease() bool {
	c.stateMu.Lock()
	c.active--
	shouldRelease := c.closedAtomic.Load() && c.active == 0 && !c.released
	if shouldRelease {
		c.released = true
	}
	c.stateMu.Unlock()
	return shouldRelease
}

func (c *reuseConn) leave() {
	if c.leaveAcquireRelease() {
		_ = c.releaseSession()
	}
}

func (c *reuseConn) Read(b []byte) (int, error) {
	if !c.enter() {
		return 0, net.ErrClosed
	}
	defer c.leave()
	if c.peerEOF.Load() {
		return 0, io.EOF
	}
	if !c.reqSent.Load() {
		attempted, err := c.s.writeConnectOnlyChecked(&c.closedAtomic, &c.writeClosed, &c.reqSent, CommandConnectV2, c.userKey, c.host, c.port)
		if err != nil {
			if attempted {
				c.dirty.Store(true)
			}
			return 0, err
		}
	}
	n, err := c.s.readStream(b)
	if err == nil {
		return n, nil
	}
	if errors.Is(err, errZeroChunk) && !c.s.replyErrSeen.Load() {
		c.peerEOF.Store(true)
		return n, io.EOF
	}
	if isTimeoutErr(err) && !c.s.replyErrSeen.Load() {
		return n, err
	}
	c.dirty.Store(true)
	return n, err
}

func (c *reuseConn) Write(b []byte) (int, error) {
	if !c.enter() {
		return 0, net.ErrClosed
	}
	defer c.leave()
	if c.writeClosed.Load() {
		return 0, net.ErrClosed
	}
	if len(b) == 0 {
		return 0, nil
	}
	attempted, err := c.s.writeStreamOrConnectChecked(&c.closedAtomic, &c.writeClosed, &c.reqSent, CommandConnectV2, c.userKey, c.host, c.port, b)
	if err != nil {
		if attempted {
			c.dirty.Store(true)
		}
		return 0, err
	}
	return len(b), nil
}

func (c *reuseConn) closeWriteDirect() error {
	c.closeWriteOnce.Do(func() {
		c.closeWriteErr = c.s.closeWriteWithConnect(&c.writeClosed, &c.reqSent, CommandConnectV2, c.userKey, c.host, c.port)
		if c.closeWriteErr != nil {
			c.dirty.Store(true)
		}
	})
	return c.closeWriteErr
}

func (c *reuseConn) CloseWrite() error {
	if !c.enter() {
		return net.ErrClosed
	}
	defer c.leave()
	return c.closeWriteDirect()
}

func (c *reuseConn) releaseSession() error {
	if c.dirty.Load() {
		return c.s.close()
	}
	if !c.reqSent.Load() {
		if c.pool.canAcceptReady(c.poolGen) {
			if err := c.s.resetForReuse(); err == nil {
				c.pool.put(c.s, c.poolGen)
				return nil
			}
		}
		return c.s.close()
	}
	if c.peerEOF.Load() {
		if c.pool.canAcceptReady(c.poolGen) {
			canCloseWrite := c.writeClosed.Load()
			if !canCloseWrite {
				wt := min(reuseDrainTimeout, 2*time.Second)
				canCloseWrite = c.s.conn.SetWriteDeadline(time.Now().Add(wt)) == nil
			}
			if canCloseWrite && c.closeWriteDirect() == nil {
				if err := c.s.resetForReuse(); err == nil {
					c.pool.put(c.s, c.poolGen)
					return nil
				}
			}
		}
		return c.s.close()
	}
	needCloseWrite := !c.writeClosed.Load()
	c.writeClosed.Store(true)
	if c.pool.startDrain(c.s, c.poolGen, needCloseWrite) {
		return nil
	}
	return c.s.close()
}

func (c *reuseConn) Close() error {
	c.closeOnce.Do(func() {
		c.stateMu.Lock()
		c.closedAtomic.Store(true)
		if c.active == 0 && !c.released {
			c.released = true
			c.stateMu.Unlock()
			c.closeErr = c.releaseSession()
			return
		}
		// Pin active while interrupting blocked I/O so releaseSession cannot
		// return the session to the pool before SetDeadline returns.
		c.active++
		c.stateMu.Unlock()
		_ = c.s.conn.SetDeadline(time.Now())
		if c.leaveAcquireRelease() {
			c.closeErr = c.releaseSession()
		}
	})
	return c.closeErr
}

func (c *reuseConn) LocalAddr() net.Addr  { return c.s.conn.LocalAddr() }
func (c *reuseConn) RemoteAddr() net.Addr { return c.s.conn.RemoteAddr() }

func (c *reuseConn) SetDeadline(t time.Time) error {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if c.closedAtomic.Load() {
		return net.ErrClosed
	}
	return c.s.conn.SetDeadline(t)
}

func (c *reuseConn) SetReadDeadline(t time.Time) error {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if c.closedAtomic.Load() {
		return net.ErrClosed
	}
	return c.s.conn.SetReadDeadline(t)
}

func (c *reuseConn) SetWriteDeadline(t time.Time) error {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if c.closedAtomic.Load() {
		return net.ErrClosed
	}
	return c.s.conn.SetWriteDeadline(t)
}
