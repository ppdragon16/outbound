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
	reusePoolMaxSize        = 10
	reusePoolMaxIdleAge     = 60 * time.Second
	reusePoolExpireInterval = 20 * time.Second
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
	if s.wMu.TryLock() {
		s.w.release()
		s.wMu.Unlock()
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
	s.rMu.Unlock()
	return nil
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

// lockWrite acquires wMu unless the session is already closed. Callers must
// always pair a true return with unlockWrite(extraRelease).
func (s *snellSession) lockWrite() bool {
	if s.closed.Load() {
		return false
	}
	s.wMu.Lock()
	if s.closed.Load() {
		s.w.release()
		s.wMu.Unlock()
		return false
	}
	return true
}

func (s *snellSession) unlockWrite(extra *[]byte) {
	if s.closed.Load() {
		if extra != nil {
			releasePooledBuf(extra)
		}
		s.w.release()
	}
	s.wMu.Unlock()
	if s.closed.Load() {
		s.wMu.Lock()
		if extra != nil {
			releasePooledBuf(extra)
		}
		s.w.release()
		s.wMu.Unlock()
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
	if !s.lockWrite() {
		return net.ErrClosed
	}
	defer s.unlockWrite(nil)
	return s.w.writeStream(p)
}

func (s *snellSession) writeZeroChunk() error {
	if !s.lockWrite() {
		return net.ErrClosed
	}
	defer s.unlockWrite(nil)
	return s.w.writeZeroChunk()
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
	rec, err := s.r.readRecord()
	if err != nil {
		return err
	}
	if len(rec) == 0 {
		s.rBuf = nil
		return errUnexpectedReply
	}
	s.rBuf = rec[1:]
	switch rec[0] {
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
		return fmt.Errorf("%w: 0x%02x", errUnexpectedReply, rec[0])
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
	if c.writeClosed.Load() {
		return 0, net.ErrClosed
	}
	if err := c.s.writeStream(b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *streamConn) CloseWrite() error {
	c.closeWriteOnce.Do(func() {
		c.writeClosed.Store(true)
		c.closeWriteErr = c.s.writeZeroChunk()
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
	mu      sync.Mutex
	closed  bool
	entries []poolEntry
	stop    chan struct{}
	ticking bool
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

func (p *sessionPool) take() *snellSession {
	now := time.Now()
	var expired []*snellSession
	var chosen *snellSession

	p.mu.Lock()
	if !p.closed {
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
	return chosen
}

func (p *sessionPool) put(s *snellSession) {
	now := time.Now()
	var expired []*snellSession
	keep := false

	p.mu.Lock()
	if !p.closed {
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
		if len(p.entries) < reusePoolMaxSize {
			p.entries = append(p.entries, poolEntry{session: s, idleFrom: now})
			keep = true
			if !p.ticking {
				p.ticking = true
				go p.expireLoop()
			}
		}
	}
	p.mu.Unlock()

	for _, ex := range expired {
		_ = ex.close()
	}
	if !keep {
		_ = s.close()
	}
}

func (p *sessionPool) expireLoop() {
	ticker := time.NewTicker(reusePoolExpireInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			now := time.Now()
			var expired []*snellSession
			p.mu.Lock()
			if p.closed {
				p.ticking = false
				p.mu.Unlock()
				return
			}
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
		case <-p.stop:
			return
		}
	}
}

func (p *sessionPool) close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	entries := p.entries
	p.entries = nil
	close(p.stop)
	p.mu.Unlock()
	for _, e := range entries {
		_ = e.session.close()
	}
}

type reuseConn struct {
	s    *snellSession
	pool *sessionPool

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
	if err := c.s.writeStream(b); err != nil {
		c.dirty.Store(true)
		return 0, err
	}
	return len(b), nil
}

func (c *reuseConn) closeWriteDirect() error {
	c.closeWriteOnce.Do(func() {
		c.writeClosed.Store(true)
		c.closeWriteErr = c.s.writeZeroChunk()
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
		if c.inflight.Load() == 0 && !c.dirty.Load() && c.peerEOF.Load() && c.replyRead.Load() {
			if err := c.closeWriteDirect(); err == nil {
				if err := c.s.resetForReuse(); err == nil {
					c.pool.put(c.s)
					return
				}
			}
		}
		c.closeErr = c.s.close()
	})
	return c.closeErr
}

func (c *reuseConn) LocalAddr() net.Addr                { return c.s.conn.LocalAddr() }
func (c *reuseConn) RemoteAddr() net.Addr               { return c.s.conn.RemoteAddr() }
func (c *reuseConn) SetDeadline(t time.Time) error      { return c.s.conn.SetDeadline(t) }
func (c *reuseConn) SetReadDeadline(t time.Time) error  { return c.s.conn.SetReadDeadline(t) }
func (c *reuseConn) SetWriteDeadline(t time.Time) error { return c.s.conn.SetWriteDeadline(t) }
