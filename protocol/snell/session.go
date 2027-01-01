package snell

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
)

const (
	reusePoolMaxSize         = 10
	reusePoolMaxIdleAge      = 180 * time.Second
	reusePoolExpireInterval  = 20 * time.Second
	reuseWaitingDiscardLimit = 0x80001
)

var (
	reuseDrainTimeout     = 10 * time.Second
	errDrainLimitExceeded = errors.New("snell: server sent too much data after client EOF")
)

type snellSession struct {
	conn net.Conn
	r    recordReader
	w    recordWriter

	rMu       sync.Mutex
	rBuf      []byte
	replyRead bool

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

func (s *snellSession) writeConnectRequest(cmd byte, userKey []byte, host string, port uint16) error {
	var buf [3 + MaxClientIDLen + 1 + 255 + 2]byte
	off := 0
	buf[off] = RequestVersion
	buf[off+1] = cmd
	buf[off+2] = byte(len(userKey))
	off += 3
	off += copy(buf[off:], userKey)
	buf[off] = byte(len(host))
	off++
	off += copy(buf[off:], host)
	binary.BigEndian.PutUint16(buf[off:off+2], port)
	off += 2
	return s.writeStream(buf[:off])
}

func (s *snellSession) writeUDPRequest(userKey []byte) error {
	var buf [3 + MaxClientIDLen]byte
	buf[0] = RequestVersion
	buf[1] = CommandUDP
	buf[2] = byte(len(userKey))
	n := 3 + copy(buf[3:], userKey)
	return s.writeStream(buf[:n])
}

func (s *snellSession) writeStream(p []byte) error {
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if s.closed.Load() {
		return net.ErrClosed
	}
	return s.w.writeStream(p)
}

func (s *snellSession) writeStreamChecked(writeClosed *atomic.Bool, p []byte) (attempted bool, err error) {
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if s.closed.Load() || writeClosed.Load() {
		return false, net.ErrClosed
	}
	if len(p) == 0 {
		return false, nil
	}
	return true, s.w.writeStream(p)
}

func (s *snellSession) closeWrite(writeClosed *atomic.Bool) error {
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if writeClosed != nil {
		writeClosed.Store(true)
	}
	if s.closed.Load() {
		return net.ErrClosed
	}
	return s.w.writeZeroChunk()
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

func (s *snellSession) readReplyLocked() error {
	if s.replyRead {
		return nil
	}
	opcode, err := s.readReplyByteLocked()
	if err != nil {
		s.rBuf = nil
		return err
	}
	switch opcode {
	case ReplyTunnel:
		s.replyRead = true
		return nil
	case ReplyError:
		code, err := s.readReplyByteLocked()
		if err != nil {
			s.rBuf = nil
			return err
		}
		msgLen, err := s.readReplyByteLocked()
		if err != nil {
			s.rBuf = nil
			return err
		}
		var msgBuf [255]byte
		msg := msgBuf[:msgLen]
		read := 0
		for read < int(msgLen) {
			if len(s.rBuf) == 0 {
				next, err := s.r.readRecord()
				if err != nil {
					s.rBuf = nil
					return err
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
	if _, err := c.s.writeStreamChecked(&c.writeClosed, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *streamConn) CloseWrite() error {
	c.closeWriteOnce.Do(func() {
		c.closeWriteErr = c.s.closeWrite(&c.writeClosed)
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
	mu       sync.Mutex
	closed   bool
	gen      uint64
	entries  []poolEntry
	draining map[*snellSession]struct{}
	stop     chan struct{}
	ticking  bool
}

func newSessionPool() *sessionPool {
	return &sessionPool{
		stop: make(chan struct{}),
	}
}

func (p *sessionPool) isClosed() bool {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	return closed
}

func (p *sessionPool) generation() (uint64, bool) {
	p.mu.Lock()
	gen, open := p.gen, !p.closed
	p.mu.Unlock()
	return gen, open
}

func (p *sessionPool) canAcceptReady(gen uint64) bool {
	now := time.Now()
	p.mu.Lock()
	if p.closed || p.gen != gen {
		p.mu.Unlock()
		return false
	}
	expired := p.pruneExpiredLocked(now)
	ok := len(p.entries) < reusePoolMaxSize
	p.mu.Unlock()
	closeAfterPoolOp(expired, nil, true)
	return ok
}

func (p *sessionPool) take() (*snellSession, uint64) {
	now := time.Now()
	var expired []*snellSession
	var chosen *snellSession
	var gen uint64

	p.mu.Lock()
	if !p.closed {
		gen = p.gen
		n := len(p.entries)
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
	p.mu.Unlock()

	for _, s := range expired {
		_ = s.close()
	}
	return chosen, gen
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
	if len(p.entries) < reusePoolMaxSize {
		p.entries = append(p.entries, poolEntry{session: s, idleFrom: now})
		keep = true
		if !p.ticking {
			p.ticking = true
			go p.expireLoop(p.stop)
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
	if len(p.entries)+len(p.draining) >= reusePoolMaxSize {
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

func (p *sessionPool) expireLoop(stop chan struct{}) {
	ticker := time.NewTicker(reusePoolExpireInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			now := time.Now()
			p.mu.Lock()
			if p.closed || p.stop != stop {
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
		case <-stop:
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
	entries := p.entries
	p.entries = nil
	draining := p.collectDrainingLocked()
	close(p.stop)
	p.mu.Unlock()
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
	entries := p.entries
	p.entries = nil
	draining := p.collectDrainingLocked()
	if p.closed {
		p.closed = false
		p.stop = make(chan struct{})
		p.ticking = false
	}
	p.mu.Unlock()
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

	inflight       atomic.Int32
	closed         atomic.Bool
	writeClosed    atomic.Bool
	peerEOF        atomic.Bool
	dirty          atomic.Bool
	replyRead      atomic.Bool
	closeWriteOnce sync.Once
	closeWriteErr  error
	closeOnce      sync.Once
	closeErr       error
}

func (c *reuseConn) Read(b []byte) (int, error) {
	c.inflight.Add(1)
	defer c.inflight.Add(-1)
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if c.peerEOF.Load() {
		return 0, io.EOF
	}
	n, err := c.s.readStream(b)
	if err == nil {
		c.replyRead.Store(true)
		return n, nil
	}
	if errors.Is(err, errZeroChunk) {
		c.replyRead.Store(true)
		c.peerEOF.Store(true)
		return n, io.EOF
	}
	c.dirty.Store(true)
	return n, err
}

func (c *reuseConn) Write(b []byte) (int, error) {
	c.inflight.Add(1)
	defer c.inflight.Add(-1)
	if c.closed.Load() || c.writeClosed.Load() {
		return 0, net.ErrClosed
	}
	if len(b) == 0 {
		return 0, nil
	}
	attempted, err := c.s.writeStreamChecked(&c.writeClosed, b)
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
		c.closeWriteErr = c.s.closeWrite(&c.writeClosed)
		if c.closeWriteErr != nil {
			c.dirty.Store(true)
		}
	})
	return c.closeWriteErr
}

func (c *reuseConn) CloseWrite() error {
	c.inflight.Add(1)
	defer c.inflight.Add(-1)
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.closeWriteDirect()
}

func (c *reuseConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		if c.inflight.Load() == 0 && !c.dirty.Load() && c.replyRead.Load() {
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
							return
						}
					}
				}
			} else {
				needCloseWrite := !c.writeClosed.Load()
				c.writeClosed.Store(true)
				if c.pool.startDrain(c.s, c.poolGen, needCloseWrite) {
					return
				}
			}
		}
		c.closeErr = c.s.close()
	})
	return c.closeErr
}

func (c *reuseConn) LocalAddr() net.Addr  { return c.s.conn.LocalAddr() }
func (c *reuseConn) RemoteAddr() net.Addr { return c.s.conn.RemoteAddr() }

func (c *reuseConn) SetDeadline(t time.Time) error {
	c.inflight.Add(1)
	defer c.inflight.Add(-1)
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.s.conn.SetDeadline(t)
}

func (c *reuseConn) SetReadDeadline(t time.Time) error {
	c.inflight.Add(1)
	defer c.inflight.Add(-1)
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.s.conn.SetReadDeadline(t)
}

func (c *reuseConn) SetWriteDeadline(t time.Time) error {
	c.inflight.Add(1)
	defer c.inflight.Add(-1)
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.s.conn.SetWriteDeadline(t)
}
