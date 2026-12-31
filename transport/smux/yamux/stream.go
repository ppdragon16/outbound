package yamux

import (
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/pool"
)

var zeroTCPAddr = &net.TCPAddr{}

// Stream represents a single multiplexed bidirectional stream inside a Session.
type Stream struct {
	session *Session
	id      uint32

	readMu       sync.Mutex
	recvMu       sync.Mutex
	recvBuf      []byte
	recvOff      int
	recvConsumed uint32
	recvEOF      bool
	recvReset    bool
	recvNotify   chan struct{}

	writeMu      sync.Mutex
	enqueueMu    sync.Mutex // serializes DATA and FIN enqueue ordering on dataCh
	sendMu       sync.Mutex
	sendWindow   uint32
	localClosed  bool
	remoteReset  bool
	sessionDead  bool
	needACK      atomic.Bool
	sendNotify   chan struct{}
	closeOnce    sync.Once
	streamClosed atomic.Bool
	streamDie    chan struct{}

	readDeadline  atomic.Pointer[time.Time]
	writeDeadline atomic.Pointer[time.Time]
}

func newStream(s *Session, id uint32, incoming bool) *Stream {
	st := &Stream{
		session:    s,
		id:         id,
		sendWindow: initialStreamWindow,
		recvNotify: make(chan struct{}, 1),
		sendNotify: make(chan struct{}, 1),
		streamDie:  make(chan struct{}),
	}
	if incoming {
		st.needACK.Store(true)
	}
	return st
}

// ID returns the Yamux stream identifier.
func (s *Stream) ID() uint32 {
	return s.id
}

func (s *Stream) signalRecv() {
	select {
	case s.recvNotify <- struct{}{}:
	default:
	}
}

func (s *Stream) signalSend() {
	select {
	case s.sendNotify <- struct{}{}:
	default:
	}
}

func (s *Stream) sendACKIfNeeded() {
	if s.needACK.CompareAndSwap(true, false) {
		s.session.enqueueCtrl(makeHeader(typeWindowUpdate, flagACK, s.id, 0))
	}
}

func (s *Stream) isResetOrClosed() bool {
	if s.streamClosed.Load() {
		return true
	}
	s.recvMu.Lock()
	r := s.recvReset
	s.recvMu.Unlock()
	return r
}

func (s *Stream) addSendWindow(delta uint32) {
	s.sendMu.Lock()
	if delta > math.MaxUint32-s.sendWindow {
		s.sendWindow = math.MaxUint32
	} else {
		s.sendWindow += delta
	}
	s.sendMu.Unlock()
	s.signalSend()
}

func (s *Stream) appendRecv(data []byte) bool {
	s.recvMu.Lock()
	if s.recvEOF || s.recvReset {
		s.recvMu.Unlock()
		return true
	}
	if s.recvOff > 0 && s.recvOff == len(s.recvBuf) {
		s.recvBuf = s.recvBuf[:0]
		s.recvOff = 0
	} else if s.recvOff > len(s.recvBuf)/2 && s.recvOff > 4096 {
		n := copy(s.recvBuf, s.recvBuf[s.recvOff:])
		s.recvBuf = s.recvBuf[:n]
		s.recvOff = 0
	}
	// Enforce receive window upper bound (2x initial window headroom for in-flight frames).
	if len(s.recvBuf)-s.recvOff+len(data) > int(initialStreamWindow*2) {
		s.recvMu.Unlock()
		return false
	}
	s.recvBuf = append(s.recvBuf, data...)
	s.recvMu.Unlock()
	s.signalRecv()
	return true
}

func (s *Stream) processFlags(flags uint16) {
	if flags&flagRST != 0 {
		s.recvMu.Lock()
		s.recvReset = true
		s.recvEOF = true
		s.recvMu.Unlock()
		s.sendMu.Lock()
		s.remoteReset = true
		s.sendMu.Unlock()
		s.signalRecv()
		s.signalSend()
		s.session.removeStream(s.id)
		return
	}
	if flags&flagFIN != 0 {
		s.recvMu.Lock()
		s.recvEOF = true
		s.recvMu.Unlock()
		s.signalRecv()
		s.removeIfBothClosed()
	}
}

func (s *Stream) forceClose() {
	s.sendMu.Lock()
	s.sessionDead = true
	s.sendMu.Unlock()
	s.closeStreamDie()
	s.signalRecv()
	s.signalSend()
}

func (s *Stream) closeStreamDie() {
	s.closeOnce.Do(func() {
		close(s.streamDie)
	})
}

func (s *Stream) removeIfBothClosed() {
	s.recvMu.Lock()
	remoteDone := s.recvEOF || s.recvReset
	s.recvMu.Unlock()
	s.sendMu.Lock()
	localDone := s.localClosed || s.remoteReset
	s.sendMu.Unlock()
	if remoteDone && localDone {
		s.session.removeStream(s.id)
	}
}

func (s *Stream) Read(p []byte) (int, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}

	for {
		s.recvMu.Lock()
		if s.recvOff < len(s.recvBuf) {
			n := copy(p, s.recvBuf[s.recvOff:])
			s.recvOff += n
			if s.recvOff == len(s.recvBuf) {
				s.recvBuf = s.recvBuf[:0]
				s.recvOff = 0
			}
			s.recvConsumed += uint32(n)
			var winDelta uint32
			if !s.recvEOF && !s.recvReset && !s.streamClosed.Load() && s.recvConsumed >= initialStreamWindow/2 {
				winDelta = s.recvConsumed
				s.recvConsumed = 0
			}
			s.recvMu.Unlock()
			if winDelta > 0 {
				var flags uint16
				if s.needACK.CompareAndSwap(true, false) {
					flags = flagACK
				}
				s.session.enqueueCtrl(makeHeader(typeWindowUpdate, flags, s.id, winDelta))
			}
			return n, nil
		}
		if s.recvReset {
			s.recvMu.Unlock()
			return 0, ErrStreamReset
		}
		if s.recvEOF {
			s.recvMu.Unlock()
			return 0, io.EOF
		}
		s.recvMu.Unlock()
		if s.streamClosed.Load() {
			return 0, ErrStreamClosed
		}

		var timer *time.Timer
		var timerCh <-chan time.Time
		if dl := s.readDeadline.Load(); dl != nil && !dl.IsZero() {
			wait := time.Until(*dl)
			if wait <= 0 {
				return 0, ErrTimeout
			}
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}

		select {
		case <-s.recvNotify:
			if timer != nil {
				timer.Stop()
			}
		case <-s.streamDie:
			if timer != nil {
				timer.Stop()
			}
			// Drain any buffered data or terminal flag once before failing.
			s.recvMu.Lock()
			hasData := s.recvOff < len(s.recvBuf)
			reset := s.recvReset
			eof := s.recvEOF
			s.recvMu.Unlock()
			if hasData {
				continue
			}
			if reset {
				return 0, ErrStreamReset
			}
			if eof {
				return 0, io.EOF
			}
			s.sendMu.Lock()
			dead := s.sessionDead
			s.sendMu.Unlock()
			if dead {
				return 0, ErrSessionShutdown
			}
			return 0, ErrStreamClosed
		case <-s.session.die:
			if timer != nil {
				timer.Stop()
			}
			s.recvMu.Lock()
			hasData := s.recvOff < len(s.recvBuf)
			s.recvMu.Unlock()
			if hasData {
				continue
			}
			return 0, ErrSessionShutdown
		case <-timerCh:
			return 0, ErrTimeout
		}
	}
}

func (s *Stream) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	total := len(p)
	if total == 0 {
		return 0, nil
	}

	written := 0
	for len(p) > 0 {
		chunk, err := s.acquireSendWindow(uint32(len(p)))
		if err != nil {
			return written, err
		}
		buf := pool.GetBuffer(int(chunk))
		copy(buf, p[:chunk])

		var flags uint16
		if s.needACK.CompareAndSwap(true, false) {
			flags = flagACK
		}
		df := dataFrame{
			hdr:     makeHeader(typeData, flags, s.id, chunk),
			payload: buf,
		}
		if err := s.enqueueData(df); err != nil {
			pool.PutBuffer(buf)
			s.addSendWindow(chunk)
			return written, err
		}
		written += int(chunk)
		p = p[chunk:]
	}
	return written, nil
}

func (s *Stream) acquireSendWindow(want uint32) (uint32, error) {
	for {
		s.sendMu.Lock()
		if s.localClosed || s.streamClosed.Load() {
			s.sendMu.Unlock()
			return 0, ErrStreamClosed
		}
		if s.remoteReset {
			s.sendMu.Unlock()
			return 0, ErrStreamReset
		}
		if s.sessionDead || s.session.IsClosed() {
			s.sendMu.Unlock()
			return 0, ErrSessionShutdown
		}
		if s.sendWindow > 0 {
			n := min(want, s.sendWindow, maxFramePayload)
			s.sendWindow -= n
			s.sendMu.Unlock()
			return n, nil
		}
		s.sendMu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if dl := s.writeDeadline.Load(); dl != nil && !dl.IsZero() {
			wait := time.Until(*dl)
			if wait <= 0 {
				return 0, ErrTimeout
			}
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}

		select {
		case <-s.sendNotify:
			if timer != nil {
				timer.Stop()
			}
		case <-s.streamDie:
			if timer != nil {
				timer.Stop()
			}
			return 0, ErrStreamClosed
		case <-s.session.die:
			if timer != nil {
				timer.Stop()
			}
			return 0, ErrSessionShutdown
		case <-timerCh:
			return 0, ErrTimeout
		}
	}
}

func (s *Stream) enqueueData(df dataFrame) error {
	s.enqueueMu.Lock()
	defer s.enqueueMu.Unlock()
	// Re-signal dataSpace if this writer consumed a wake token and exits
	// without enqueueing so another blocked writer cannot stall forever.
	signalSpace := false
	defer func() {
		if signalSpace {
			s.session.signalDataSpace()
		}
	}()

	for {
		s.sendMu.Lock()
		closed := s.localClosed || s.streamClosed.Load()
		reset := s.remoteReset
		dead := s.sessionDead || s.session.IsClosed()
		s.sendMu.Unlock()
		if closed {
			return ErrStreamClosed
		}
		if reset {
			return ErrStreamReset
		}
		if dead {
			return ErrSessionShutdown
		}

		var timer *time.Timer
		var timerCh <-chan time.Time
		if dl := s.writeDeadline.Load(); dl != nil && !dl.IsZero() {
			wait := time.Until(*dl)
			if wait <= 0 {
				return ErrTimeout
			}
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}

		ok, qClosed := s.session.tryEnqueueData(df)
		if ok {
			signalSpace = false
			if timer != nil {
				timer.Stop()
			}
			return nil
		}
		if qClosed {
			signalSpace = false
			if timer != nil {
				timer.Stop()
			}
			return ErrSessionShutdown
		}

		select {
		case <-s.session.dataSpace:
			signalSpace = true
		case <-s.sendNotify:
		case <-s.streamDie:
			if timer != nil {
				timer.Stop()
			}
			return ErrStreamClosed
		case <-s.session.die:
			if timer != nil {
				timer.Stop()
			}
			return ErrSessionShutdown
		case <-timerCh:
			return ErrTimeout
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// CloseWrite sends a FIN frame to half-close the write direction while keeping
// the read side open.
func (s *Stream) CloseWrite() error {
	s.sendMu.Lock()
	if s.localClosed {
		s.sendMu.Unlock()
		return nil
	}
	s.localClosed = true
	shouldSend := !s.remoteReset && !s.sessionDead && !s.session.IsClosed()
	s.sendMu.Unlock()
	// Wake any blocked enqueueData before taking enqueueMu.
	s.signalSend()

	if shouldSend {
		var flags uint16 = flagFIN
		if s.needACK.CompareAndSwap(true, false) {
			flags |= flagACK
		}
		// Always enqueue FIN in the same FIFO queue as DATA so FIN can never
		// overtake queued DATA frames on slow links.
		df := dataFrame{hdr: makeHeader(typeWindowUpdate, flags, s.id, 0)}
		s.enqueueMu.Lock()
		for {
			ok, qClosed := s.session.tryEnqueueData(df)
			if ok || qClosed {
				break
			}
			select {
			case <-s.session.dataSpace:
			case <-s.session.die:
				goto done
			}
		}
	done:
		s.enqueueMu.Unlock()
	}
	s.removeIfBothClosed()
	return nil
}

// Close closes both directions of the stream and releases it from the session.
func (s *Stream) Close() error {
	if s.streamClosed.CompareAndSwap(false, true) {
		// Signal streamDie before CloseWrite so any blocked Write exits and
		// releases enqueueMu promptly.
		s.closeStreamDie()
		s.signalRecv()
		s.signalSend()

		_ = s.CloseWrite()
		s.recvMu.Lock()
		hadUnread := s.recvOff < len(s.recvBuf)
		remoteDone := s.recvEOF || s.recvReset
		s.recvBuf = nil
		s.recvOff = 0
		s.recvEOF = true
		s.recvMu.Unlock()

		if hadUnread && !remoteDone && !s.session.IsClosed() {
			s.session.enqueueCtrl(makeHeader(typeWindowUpdate, flagRST, s.id, 0))
		}
		s.session.removeStream(s.id)
	}
	return nil
}

func (s *Stream) LocalAddr() net.Addr {
	if a := s.session.conn.LocalAddr(); a != nil {
		return a
	}
	return zeroTCPAddr
}

func (s *Stream) RemoteAddr() net.Addr {
	if a := s.session.conn.RemoteAddr(); a != nil {
		return a
	}
	return zeroTCPAddr
}

func (s *Stream) SetDeadline(t time.Time) error {
	cp1 := t
	cp2 := t
	s.readDeadline.Store(&cp1)
	s.writeDeadline.Store(&cp2)
	s.signalRecv()
	s.signalSend()
	return nil
}

func (s *Stream) SetReadDeadline(t time.Time) error {
	cp := t
	s.readDeadline.Store(&cp)
	s.signalRecv()
	return nil
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	cp := t
	s.writeDeadline.Store(&cp)
	s.signalSend()
	return nil
}
