package mux

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/pool"
)

const (
	// maxMuxWriteChunkSize ensures 8 (frame header) + chunk == 32768 (exact 32 KiB pool class).
	maxMuxWriteChunkSize = 32768 - 8
	// writeDeadlineRefreshInterval throttles per-frame SetWriteDeadline syscalls/timers.
	writeDeadlineRefreshInterval = 2 * time.Second
	writeDeadlineDuration        = 8 * time.Second
)

type session struct {
	conn                  net.Conn
	writeMu               sync.Mutex
	lastWriteDeadlineNano int64   // guarded by writeMu
	endFrame              [6]byte // guarded by writeMu

	streams   map[uint16]*stream
	streamsMu sync.RWMutex

	nextID atomic.Uint32

	writeFailed atomic.Bool // set when openStream fails, prevents session reuse
	closed      atomic.Bool
	idleTimeout time.Duration
	idleTimer   *time.Timer
	idleMu      sync.Mutex
}

func newSession(conn net.Conn, idleTimeout time.Duration) *session {
	setKeepAlive(conn, 30*time.Second)

	s := &session{
		conn:        conn,
		streams:     make(map[uint16]*stream),
		idleTimeout: idleTimeout,
	}
	go s.run()
	return s
}

// setKeepAlive enables TCP keepalive on the underlying TCP connection,
// unwrapping TLS, uTLS and other intermediate layers.
func setKeepAlive(conn net.Conn, period time.Duration) {
	type keepAliver interface {
		SetKeepAlive(bool) error
		SetKeepAlivePeriod(time.Duration) error
	}
	for range 8 {
		if k, ok := conn.(keepAliver); ok {
			_ = k.SetKeepAlive(true)
			_ = k.SetKeepAlivePeriod(period)
			return
		}
		if nc, ok := conn.(interface{ NetConn() net.Conn }); ok {
			conn = nc.NetConn()
			continue
		}
		if u, ok := conn.(interface{ Unwrap() net.Conn }); ok {
			conn = u.Unwrap()
			continue
		}
		if up, ok := conn.(interface{ Upstream() any }); ok {
			if next, ok := up.Upstream().(net.Conn); ok && next != nil && next != conn {
				conn = next
				continue
			}
		}
		break
	}
}

func (s *session) run() {
	defer s.Close()

	// Buffered reads: each session message is decoded from three 2-byte
	// ReadFulls (metaLen/id/status) plus a payload - without buffering that
	// is 3+ read syscalls per message even when a whole message sits in one
	// TCP segment. run() is the session's only reader of s.conn, and no
	// read deadline is ever set on it, so buffering is safe here. The
	// adaptive reader starts at 2KiB and grows to 32KiB under burst load.
	// Everything below MUST read through br: mixing buffered header reads
	// with raw s.conn payload reads drops bytes the reader already buffered.
	br := iout.NewAdaptiveReader(s.conn)
	defer br.Release()

	var (
		hdr     [6]byte // metaLen(2) + id(2) + status(2)
		dataLen [2]byte
	)

	discardData := func() error {
		if _, err := io.ReadFull(br, dataLen[:]); err != nil {
			return err
		}
		dLen := int(binary.BigEndian.Uint16(dataLen[:]))
		if dLen > 0 {
			if _, err := io.CopyN(io.Discard, br, int64(dLen)); err != nil {
				return err
			}
		}
		return nil
	}

	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		mLen := binary.BigEndian.Uint16(hdr[0:2])
		if mLen < 4 || mLen > 512 {
			return
		}
		sid := binary.BigEndian.Uint16(hdr[2:4])
		opcode := hdr[4]
		opts := hdr[5]

		if mLen > 4 {
			if _, err := io.CopyN(io.Discard, br, int64(mLen-4)); err != nil {
				return
			}
		}

		switch opcode {
		case SessionStatusKeepAlive:
			if opts&OptionData != 0 {
				if err := discardData(); err != nil {
					return
				}
			}
			continue

		case SessionStatusKeep:
			if opts&OptionData == 0 {
				continue
			}

			s.streamsMu.RLock()
			st, ok := s.streams[sid]
			s.streamsMu.RUnlock()
			if ok {
				if err := st.readData(br); err != nil {
					return
				}
			} else {
				if err := discardData(); err != nil {
					return
				}
			}

		case SessionStatusEnd:
			var st *stream
			var ok bool
			if opts&OptionData != 0 {
				s.streamsMu.RLock()
				st, ok = s.streams[sid]
				s.streamsMu.RUnlock()
				if ok {
					if err := st.readData(br); err != nil {
						return
					}
				} else {
					if err := discardData(); err != nil {
						return
					}
				}
			}
			s.streamsMu.RLock()
			cur, exists := s.streams[sid]
			s.streamsMu.RUnlock()
			if exists {
				cur.closeRemote()
			}
		default:
			return
		}
	}
}

// openStream sends a SessionStatusNew frame and returns a new stream.
func (s *session) openStream(network string, host string, port int) (*stream, error) {
	var addr netip.Addr
	if common.CouldBeIP(host) {
		if a, err := netip.ParseAddr(host); err == nil {
			addr = a.Unmap()
		}
	}
	if !addr.IsValid() && len(host) > 255 {
		return nil, fmt.Errorf("mux: domain name too long: %d", len(host))
	}
	s.cancelIdleTimer()

	s.streamsMu.Lock()
	if s.closed.Load() {
		s.streamsMu.Unlock()
		return nil, io.ErrClosedPipe
	}
	var id uint16
	var allocated bool
	for range 65535 {
		cand := uint16(s.nextID.Add(1))
		if cand == 0 {
			cand = uint16(s.nextID.Add(1))
		}
		if _, exists := s.streams[cand]; !exists {
			id = cand
			allocated = true
			break
		}
	}
	if !allocated {
		s.streamsMu.Unlock()
		return nil, errors.New("mux: stream ID space exhausted")
	}
	st := newStream(s, id)
	s.streams[id] = st
	s.streamsMu.Unlock()

	var netType byte = 0x01 // TCP
	if network == "udp" {
		netType = 0x02
	}

	b := pool.GetBuffer(512)[:0]
	b = append(b, 0, 0) // metaLen placeholder
	b = binary.BigEndian.AppendUint16(b, id)
	b = append(b, SessionStatusNew, OptionNone)
	b = append(b, netType)
	b = binary.BigEndian.AppendUint16(b, uint16(port))
	if addr.IsValid() {
		if addr.Is4() {
			ip4 := addr.As4()
			b = append(b, 0x01) // IPv4
			b = append(b, ip4[:]...)
		} else {
			ip6 := addr.As16()
			b = append(b, 0x03) // IPv6
			b = append(b, ip6[:]...)
		}
	} else {
		b = append(b, 0x02) // domain
		b = append(b, byte(len(host)))
		b = append(b, host...)
	}
	binary.BigEndian.PutUint16(b[:2], uint16(len(b)-2))

	s.writeMu.Lock()
	s.refreshWriteDeadlineLocked()
	_, err := iout.WriteFull(s.conn, b)
	s.writeMu.Unlock()
	pool.PutBuffer(b)
	if err != nil {
		s.streamsMu.Lock()
		if cur, ok := s.streams[id]; ok && cur == st {
			delete(s.streams, id)
		}
		s.streamsMu.Unlock()
		s.writeFailed.Store(true)
		_ = s.Close()
		return nil, err
	}

	return st, nil
}

func (s *session) removeStream(st *stream) {
	s.streamsMu.Lock()
	if cur, ok := s.streams[st.id]; ok && cur == st {
		delete(s.streams, st.id)
	}
	empty := len(s.streams) == 0
	s.streamsMu.Unlock()
	if empty {
		s.onStreamsEmpty()
	}
}

// ActiveStreams returns the number of currently open streams.

// onStreamsEmpty starts the idle timer if configured.
func (s *session) onStreamsEmpty() {
	if s.writeFailed.Load() {
		_ = s.Close()
		return
	}
	if s.idleTimeout > 0 {
		s.startIdleTimer()
	}
}

func (s *session) startIdleTimer() {
	s.idleMu.Lock()
	defer s.idleMu.Unlock()
	if s.closed.Load() {
		return
	}
	if s.idleTimer != nil {
		s.idleTimer.Stop()
	}
	s.idleTimer = time.AfterFunc(s.idleTimeout, func() {
		// Atomically check idle and claim closure under streamsMu.Lock() so a
		// concurrent openStream cannot register a new stream in the gap.
		s.streamsMu.Lock()
		if len(s.streams) > 0 || !s.closed.CompareAndSwap(false, true) {
			s.streamsMu.Unlock()
			return
		}
		s.streamsMu.Unlock()

		s.cancelIdleTimer()
		_ = s.conn.Close()
	})
}

func (s *session) cancelIdleTimer() {
	s.idleMu.Lock()
	defer s.idleMu.Unlock()
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
}

func (s *session) ActiveStreams() int {
	s.streamsMu.RLock()
	n := len(s.streams)
	s.streamsMu.RUnlock()
	return n
}

// refreshWriteDeadlineLocked keeps an active 6-8s write deadline on s.conn,
// refreshing at most once per writeDeadlineRefreshInterval instead of calling
// SetWriteDeadline twice per frame. Caller must hold s.writeMu.
func (s *session) refreshWriteDeadlineLocked() {
	now := time.Now()
	nowNano := now.UnixNano()
	if nowNano-s.lastWriteDeadlineNano >= int64(writeDeadlineRefreshInterval) {
		_ = s.conn.SetWriteDeadline(now.Add(writeDeadlineDuration))
		s.lastWriteDeadlineNano = nowNano
	}
}

func (s *session) writeData(id uint16, data []byte) (int, error) {
	return s.writeDataWithDeadline(id, data, nil)
}

func (s *session) writeDataWithDeadline(id uint16, data []byte, deadline *atomic.Int64) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	written := 0
	for len(data) > 0 {
		if deadline != nil {
			if dl := deadline.Load(); dl != 0 && time.Now().UnixNano() > dl {
				return written, &errTimeout{}
			}
		}
		chunkLen := min(len(data), maxMuxWriteChunkSize)
		frame := pool.GetBuffer(8 + chunkLen)
		binary.BigEndian.PutUint16(frame[0:2], 4)
		binary.BigEndian.PutUint16(frame[2:4], id)
		frame[4] = SessionStatusKeep
		frame[5] = OptionData
		binary.BigEndian.PutUint16(frame[6:8], uint16(chunkLen))
		copy(frame[8:], data[:chunkLen])

		s.writeMu.Lock()
		if deadline != nil {
			if dl := deadline.Load(); dl != 0 && time.Now().UnixNano() > dl {
				s.writeMu.Unlock()
				pool.PutBuffer(frame)
				return written, &errTimeout{}
			}
		}
		s.refreshWriteDeadlineLocked()
		_, err := iout.WriteFull(s.conn, frame)
		s.writeMu.Unlock()
		pool.PutBuffer(frame)
		if err != nil {
			s.writeFailed.Store(true)
			_ = s.Close()
			return written, err
		}
		written += chunkLen
		data = data[chunkLen:]
		if deadline != nil {
			if dl := deadline.Load(); dl != 0 && time.Now().UnixNano() > dl {
				return written, &errTimeout{}
			}
		}
	}
	return written, nil
}

func (s *session) writeEnd(id uint16) error {
	s.writeMu.Lock()
	binary.BigEndian.PutUint16(s.endFrame[0:2], 4)
	binary.BigEndian.PutUint16(s.endFrame[2:4], id)
	s.endFrame[4] = SessionStatusEnd
	s.endFrame[5] = OptionNone
	s.refreshWriteDeadlineLocked()
	_, err := iout.WriteFull(s.conn, s.endFrame[:])
	s.writeMu.Unlock()
	if err != nil {
		s.writeFailed.Store(true)
		_ = s.Close()
	}
	return err
}

func (s *session) Close() error {
	if s.closed.CompareAndSwap(false, true) {
		s.cancelIdleTimer()

		s.streamsMu.Lock()
		for id, st := range s.streams {
			st.terminate()
			delete(s.streams, id)
		}
		s.streamsMu.Unlock()

		return s.conn.Close()
	}
	return nil
}

func (s *session) IsClosed() bool {
	return s.closed.Load()
}

func (s *session) IsWriteFailed() bool {
	return s.writeFailed.Load()
}
