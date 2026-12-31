package yamux

import (
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/pool"
)

const initRecvRingCap = 8

type recvChunk struct {
	buf []byte
	off int
}

var zeroTCPAddr = &net.TCPAddr{}

// Stream represents a single multiplexed bidirectional stream inside a Session.
type Stream struct {
	session *Session
	id      uint32

	readMu       sync.Mutex
	readTimer    *time.Timer // owned by readMu
	recvMu       sync.Mutex
	recvRing     []recvChunk
	recvRingInit [initRecvRingCap]recvChunk
	recvHead     int
	recvCount    int
	recvQueued   int
	recvConsumed uint32
	recvEOF      bool
	recvReset    bool
	recvNotify   chan struct{}

	writeMu      sync.Mutex
	writeTimer   *time.Timer // owned by writeMu
	enqueueMu    sync.Mutex  // serializes DATA and FIN enqueue ordering on dataCh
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

	readDeadline  atomic.Int64 // unix nano, 0 = none
	writeDeadline atomic.Int64 // unix nano, 0 = none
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
	st.recvRing = st.recvRingInit[:]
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

func (s *Stream) pushRecvChunk(buf []byte) bool {
	s.recvMu.Lock()
	if s.recvEOF || s.recvReset || s.streamClosed.Load() {
		s.recvMu.Unlock()
		pool.PutBuffer(buf)
		return true
	}
	// Enforce receive window upper bound (2x initial window headroom for in-flight frames).
	if s.recvQueued+len(buf) > int(initialStreamWindow*2) {
		s.recvMu.Unlock()
		return false
	}
	if s.recvCount == len(s.recvRing) {
		next := make([]recvChunk, len(s.recvRing)*2)
		mask := len(s.recvRing) - 1
		for i := range s.recvCount {
			next[i] = s.recvRing[(s.recvHead+i)&mask]
		}
		s.recvRing = next
		s.recvHead = 0
	}
	tail := (s.recvHead + s.recvCount) & (len(s.recvRing) - 1)
	s.recvRing[tail] = recvChunk{buf: buf}
	s.recvCount++
	s.recvQueued += len(buf)
	s.recvMu.Unlock()
	s.signalRecv()
	return true
}

func (s *Stream) releaseRecvChunksLocked() {
	if s.recvCount == 0 {
		return
	}
	mask := len(s.recvRing) - 1
	for i := range s.recvCount {
		idx := (s.recvHead + i) & mask
		if s.recvRing[idx].buf != nil {
			pool.PutBuffer(s.recvRing[idx].buf)
			s.recvRing[idx] = recvChunk{}
		}
	}
	s.recvHead = 0
	s.recvCount = 0
	s.recvQueued = 0
}

func (s *Stream) sendWindowUpdate(delta uint32) {
	if delta == 0 {
		return
	}
	var flags uint16
	if s.needACK.CompareAndSwap(true, false) {
		flags = flagACK
	}
	s.session.enqueueCtrl(makeHeader(typeWindowUpdate, flags, s.id, delta))
}

func armWaitTimer(timer *time.Timer, dlNs int64) (*time.Timer, <-chan time.Time, bool) {
	if dlNs == 0 {
		if timer != nil {
			timer.Stop()
		}
		return timer, nil, false
	}
	wait := time.Until(time.Unix(0, dlNs))
	if wait <= 0 {
		return timer, nil, true
	}
	if timer == nil {
		timer = time.NewTimer(wait)
	} else {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(wait)
	}
	return timer, timer.C, false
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

	defer func() {
		if s.readTimer != nil {
			s.readTimer.Stop()
		}
	}()

	for {
		s.recvMu.Lock()
		if s.recvCount > 0 {
			var toPut []byte
			c := &s.recvRing[s.recvHead]
			n := copy(p, c.buf[c.off:])
			c.off += n
			s.recvQueued -= n
			if c.off == len(c.buf) {
				toPut = c.buf
				*c = recvChunk{}
				s.recvHead = (s.recvHead + 1) & (len(s.recvRing) - 1)
				s.recvCount--
			}
			s.recvConsumed += uint32(n)
			var winDelta uint32
			if !s.recvEOF && !s.recvReset && !s.streamClosed.Load() && s.recvConsumed >= initialStreamWindow/2 {
				winDelta = s.recvConsumed
				s.recvConsumed = 0
			}
			s.recvMu.Unlock()
			if toPut != nil {
				pool.PutBuffer(toPut)
			}
			s.sendWindowUpdate(winDelta)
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

		var timerCh <-chan time.Time
		var expired bool
		s.readTimer, timerCh, expired = armWaitTimer(s.readTimer, s.readDeadline.Load())
		if expired {
			return 0, ErrTimeout
		}

		select {
		case <-s.recvNotify:
		case <-s.streamDie:
			// Drain any buffered data or terminal flag once before failing.
			s.recvMu.Lock()
			hasData := s.recvCount > 0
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
			s.recvMu.Lock()
			hasData := s.recvCount > 0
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
			return 0, ErrSessionShutdown
		case <-timerCh:
			return 0, ErrTimeout
		}
	}
}

func (s *Stream) WriteTo(w io.Writer) (int64, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	defer func() {
		if s.readTimer != nil {
			s.readTimer.Stop()
		}
	}()

	var total int64
	for {
		s.recvMu.Lock()
		if s.recvCount > 0 {
			c := s.recvRing[s.recvHead]
			s.recvRing[s.recvHead] = recvChunk{}
			s.recvHead = (s.recvHead + 1) & (len(s.recvRing) - 1)
			s.recvCount--
			s.recvQueued -= len(c.buf) - c.off
			s.recvMu.Unlock()

			nw, werr := w.Write(c.buf[c.off:])
			chunkLen := len(c.buf) - c.off
			pool.PutBuffer(c.buf)
			total += int64(nw)
			if werr != nil {
				return total, werr
			}
			if nw != chunkLen {
				return total, io.ErrShortWrite
			}
			if nw > 0 {
				s.recvMu.Lock()
				s.recvConsumed += uint32(nw)
				var winDelta uint32
				if !s.recvEOF && !s.recvReset && !s.streamClosed.Load() && s.recvConsumed >= initialStreamWindow/2 {
					winDelta = s.recvConsumed
					s.recvConsumed = 0
				}
				s.recvMu.Unlock()
				s.sendWindowUpdate(winDelta)
			}
			continue
		}
		if s.recvReset {
			s.recvMu.Unlock()
			return total, ErrStreamReset
		}
		if s.recvEOF {
			s.recvMu.Unlock()
			return total, nil
		}
		s.recvMu.Unlock()
		if s.streamClosed.Load() {
			return total, ErrStreamClosed
		}

		var timerCh <-chan time.Time
		var expired bool
		s.readTimer, timerCh, expired = armWaitTimer(s.readTimer, s.readDeadline.Load())
		if expired {
			return total, ErrTimeout
		}

		select {
		case <-s.recvNotify:
		case <-s.streamDie:
			s.recvMu.Lock()
			hasData := s.recvCount > 0
			reset := s.recvReset
			eof := s.recvEOF
			s.recvMu.Unlock()
			if hasData {
				continue
			}
			if reset {
				return total, ErrStreamReset
			}
			if eof {
				return total, nil
			}
			s.sendMu.Lock()
			dead := s.sessionDead
			s.sendMu.Unlock()
			if dead {
				return total, ErrSessionShutdown
			}
			return total, ErrStreamClosed
		case <-s.session.die:
			s.recvMu.Lock()
			hasData := s.recvCount > 0
			reset := s.recvReset
			eof := s.recvEOF
			s.recvMu.Unlock()
			if hasData {
				continue
			}
			if reset {
				return total, ErrStreamReset
			}
			if eof {
				return total, nil
			}
			return total, ErrSessionShutdown
		case <-timerCh:
			return total, ErrTimeout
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
		buf := pool.GetBuffer(headerSize + int(chunk))

		var flags uint16
		if s.needACK.CompareAndSwap(true, false) {
			flags = flagACK
		}
		hdr := makeHeader(typeData, flags, s.id, chunk)
		copy(buf[:headerSize], hdr[:])
		copy(buf[headerSize:], p[:chunk])

		if err := s.enqueueData(dataFrame{frame: buf}); err != nil {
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
	defer func() {
		if s.writeTimer != nil {
			s.writeTimer.Stop()
		}
	}()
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

		var timerCh <-chan time.Time
		var expired bool
		s.writeTimer, timerCh, expired = armWaitTimer(s.writeTimer, s.writeDeadline.Load())
		if expired {
			return 0, ErrTimeout
		}

		select {
		case <-s.sendNotify:
		case <-s.streamDie:
			return 0, ErrStreamClosed
		case <-s.session.die:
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

	defer func() {
		if s.writeTimer != nil {
			s.writeTimer.Stop()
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

		dlNs := s.writeDeadline.Load()
		if dlNs != 0 && !time.Now().Before(time.Unix(0, dlNs)) {
			return ErrTimeout
		}

		ok, qClosed := s.session.tryEnqueueData(df)
		if ok {
			signalSpace = false
			return nil
		}
		if qClosed {
			signalSpace = false
			return ErrSessionShutdown
		}

		var timerCh <-chan time.Time
		var expired bool
		s.writeTimer, timerCh, expired = armWaitTimer(s.writeTimer, dlNs)
		if expired {
			return ErrTimeout
		}

		select {
		case <-s.session.dataSpace:
			signalSpace = true
		case <-s.sendNotify:
		case <-s.streamDie:
			return ErrStreamClosed
		case <-s.session.die:
			return ErrSessionShutdown
		case <-timerCh:
			return ErrTimeout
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
		hadUnread := s.recvCount > 0
		remoteDone := s.recvEOF || s.recvReset
		s.releaseRecvChunksLocked()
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
	ns := common.DeadlineUnixNano(t)
	s.readDeadline.Store(ns)
	s.writeDeadline.Store(ns)
	s.signalRecv()
	s.signalSend()
	return nil
}

func (s *Stream) SetReadDeadline(t time.Time) error {
	s.readDeadline.Store(common.DeadlineUnixNano(t))
	s.signalRecv()
	return nil
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.writeDeadline.Store(common.DeadlineUnixNano(t))
	s.signalSend()
	return nil
}
