package anytls

import (
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/infra/socks"
)

type session struct {
	conn         net.Conn
	connLock     sync.Mutex
	settingsSent bool // guarded by connLock; ensures cmdSettings precedes every cmdSYN

	// writeDeadlineMu protects userWriteDeadline, activeWriteDeadline, and
	// activeWriterSID, serializing deadline updates/restorations on s.conn so
	// internal control writes (Probe, FIN, heartbeat replies) and per-stream
	// deadlined writes never clobber each other or leave a stale deadline
	// behind to poison subsequent caller writes.
	writeDeadlineMu     sync.Mutex
	userWriteDeadline   time.Time
	activeWriteDeadline time.Time
	activeWriterSID     uint32

	// flusher, when set, drains the TLS record coalescer sitting under
	// conn after each framed write burst and before the raw close, so a
	// burst leaves in one socket write and no record sits buffered past
	// the caller's write return.
	flusher interface{ Flush() error }

	streams       map[uint32]*stream
	activeStreams atomic.Int32
	streamLock    sync.RWMutex

	padding     *atomic.Pointer[paddingFactory]
	sendPadding bool
	pktCounter  atomic.Uint32
	peerVersion byte

	seq             uint64
	sid             atomic.Uint32
	closed          atomic.Bool
	writeBroken     atomic.Bool
	writeErr        error // guarded by connLock; first write/flush error that set writeBroken
	closeStreamChan chan uint32
	doneCh          chan struct{}

	heartbeatInterval time.Duration
	idleSince         time.Time

	// dialLatency is the TCP+TLS handshake duration measured when this
	// session was created. Used to prefer faster sessions during pool
	// selection and to evict slower sessions during cleanup.
	dialLatency time.Duration
}

func newSession(conn net.Conn, seq uint64) *session {
	padding := &atomic.Pointer[paddingFactory]{}
	padding.Store(DefaultPaddingFactory.Load())
	s := &session{
		conn:            conn,
		streams:         map[uint32]*stream{},
		padding:         padding,
		seq:             seq,
		closeStreamChan: make(chan uint32, 1),
		doneCh:          make(chan struct{}),
		sendPadding:     true,
	}
	return s
}

func (s *session) newStream(addr string) (*stream, error) {
	if s.Closed() {
		return nil, net.ErrClosed
	}
	// Clear any stale deadline left by another goroutine before
	// session re-entry when the session is idle. Skip while sibling
	// multiplexed streams (e.g. d.udpSession) are active so we do not
	// wipe their deadlines.
	if s.activeStreams.Load() == 0 {
		s.clearDeadlines()
	}

	tgtAddr, err := socks.ParseAddr(addr)
	if err != nil {
		return nil, err
	}

	sid := s.sid.Add(1)

	// Register the stream before emitting SYN+PSH so an immediate peer reply
	// (e.g. cmdSYNACK/cmdPSH/cmdFIN) processed by run() cannot race ahead of
	// registration and be silently dropped.
	stream := newStream(s, sid)
	s.streamLock.Lock()
	if s.closed.Load() {
		s.streamLock.Unlock()
		return nil, net.ErrClosed
	}
	s.streams[sid] = stream
	s.activeStreams.Add(1)
	s.streamLock.Unlock()

	if err := s.writeInitialStreamFrames(sid, tgtAddr); err != nil {
		s.Close()
		return nil, err
	}

	return stream, nil
}

// writeInitialStreamFrames batches cmdSettings (once, for whichever stream
// acquires connLock first) with cmdSYN and cmdPSH(tgtAddr) in a single write
// burst so cmdSettings always precedes every cmdSYN on the wire.
func (s *session) writeInitialStreamFrames(sid uint32, tgtAddr []byte) error {
	if s.closed.Load() {
		return net.ErrClosed
	}
	s.connLock.Lock()
	defer s.connLock.Unlock()
	if s.closed.Load() {
		return net.ErrClosed
	}

	syn := newFrame(cmdSYN, sid)
	initialData := newFrame(cmdPSH, sid)
	initialData.data = tgtAddr

	var framesBuf [3]frame
	var frames []frame
	if !s.settingsSent {
		settings := newFrame(cmdSettings, 0)
		settings.data = settingsBytes(s.GetPadding())
		framesBuf[0] = settings
		framesBuf[1] = syn
		framesBuf[2] = initialData
		frames = framesBuf[:3]
	} else {
		framesBuf[0] = syn
		framesBuf[1] = initialData
		frames = framesBuf[:2]
	}

	totalSize := 0
	for _, f := range frames {
		size, err := encodedFrameSize(f)
		if err != nil {
			return err
		}
		totalSize += size
	}

	buffer := pool.GetBuffer(totalSize)
	defer pool.PutBuffer(buffer)
	offset := 0
	for _, f := range frames {
		offset += encodeFrame(buffer[offset:], f)
	}
	if _, err := s.writeConnAndFlushLocked(buffer); err != nil {
		return err
	}
	s.settingsSent = true
	return nil
}

func (s *session) newPacketStream(addr, packetAddr string) (*packetStream, error) {
	ap, err := netip.ParseAddrPort(packetAddr)
	if err != nil {
		return nil, err
	}
	stream, err := s.newStream(addr)
	if err != nil {
		return nil, err
	}
	return &packetStream{
		stream: stream,
		addr:   ap,
	}, nil
}

func (s *session) removeStream(sid uint32) {
	s.streamLock.Lock()
	if _, ok := s.streams[sid]; ok {
		delete(s.streams, sid)
		s.activeStreams.Add(-1)
	}
	remaining := s.activeStreams.Load()
	s.streamLock.Unlock()

	// Clear any deadlines the stream set on the underlying connection once
	// no multiplexed streams remain active on this session.
	if remaining == 0 {
		s.clearDeadlines()
	}

	if s.closed.Load() {
		return
	}
	// Never hold streamLock across this send: manageSession acquires d.mu
	// while consuming closeStreamChan, and Close() unblocks us via doneCh
	// without closing closeStreamChan.
	select {
	case s.closeStreamChan <- sid:
	case <-s.doneCh:
	}
}

func (s *session) run() error {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("[Panic]", slog.String("stack", string(debug.Stack())))
		}
	}()
	defer s.Close()

	r := iout.NewAdaptiveReader(s.conn)
	defer r.Release()

	var header rawHeader
	for {
		if s.Closed() {
			return net.ErrClosed
		}
		if _, err := io.ReadFull(r, header[:]); err != nil {
			return err
		}
		sid := header.StreamID()
		length := int(header.Length())
		cmd := header.Cmd()
		// Reject control frames that carry a payload — these are protocol
		// violations indicating a misbehaving server.
		if length != 0 {
			switch cmd {
			case cmdFIN, cmdHeartRequest, cmdHeartResponse:
				return fmt.Errorf("invalid payload length %d for cmd %d", length, cmd)
			}
		}
		switch cmd {
		case cmdWaste:
			if _, err := io.CopyN(io.Discard, r, int64(length)); err != nil {
				return err
			}
		case cmdPSH:
			// Ignore empty PSH frames — they indicate padding only and
			// carry no payload.
			if length == 0 {
				continue
			}
			buf := pool.GetBuffer(length)
			if _, err := io.ReadFull(r, buf); err != nil {
				pool.PutBuffer(buf)
				return err
			}
			s.streamLock.RLock()
			stream, ok := s.streams[sid]
			s.streamLock.RUnlock()
			if !ok {
				pool.PutBuffer(buf)
				continue
			}
			// pushData takes ownership of buf; must not Put it.
			stream.pushData(buf)
		case cmdAlert:
			buf := pool.GetBuffer(length)
			if _, err := io.ReadFull(r, buf); err != nil {
				pool.PutBuffer(buf)
				return err
			}
			slog.Error("[Alert]", slog.String("msg", string(buf)))
			pool.PutBuffer(buf)
		case cmdFIN:
			s.streamLock.RLock()
			stream, ok := s.streams[sid]
			s.streamLock.RUnlock()
			if ok {
				stream.remoteClose()
			}
		case cmdUpdatePaddingScheme:
			if length > 0 {
				buf := pool.GetBuffer(length)
				if _, err := io.ReadFull(r, buf); err != nil {
					pool.PutBuffer(buf)
					return err
				}
				if padding := NewPaddingFactory(buf); padding != nil {
					s.SetPadding(padding)
				}
				pool.PutBuffer(buf)
			}
		case cmdSYNACK:
			if length > 0 {
				buf := pool.GetBuffer(length)
				if _, err := io.ReadFull(r, buf); err != nil {
					pool.PutBuffer(buf)
					return err
				}
				s.streamLock.RLock()
				stream, ok := s.streams[sid]
				s.streamLock.RUnlock()
				if ok {
					stream.remoteReject()
				}
				pool.PutBuffer(buf)
			}
		case cmdServerSettings:
			if length > 0 {
				buffer := pool.GetBuffer(length)
				if _, err := io.ReadFull(r, buffer); err != nil {
					pool.PutBuffer(buffer)
					return err
				}
				m := stringMapFromBytes(buffer)
				if v, err := strconv.Atoi(m["v"]); err == nil {
					s.peerVersion = byte(v)
				}
				pool.PutBuffer(buffer)
			}
		case cmdHeartRequest:
			frame := newFrame(cmdHeartResponse, sid)
			if _, err := writeFrameWithDeadline(s, frame, time.Now().Add(frameWriteTimeout)); err != nil {
				return err
			}
		case cmdHeartResponse:
		default:
			return fmt.Errorf("invalid cmd: %d", header.Cmd())
		}
	}
}

// Probe sends a lightweight heartbeat frame to verify the underlying connection
// is still alive. It returns nil if the write succeeds.
func (s *session) Probe() error {
	// The probe write carries its OWN deadline and overrides whatever write
	// deadline is on the conn. It must never CLEAR one: the heartbeat fires
	// every tick, often while a checked-out session's relay is mid-transport
	// — clearing the READ deadline disarmed the relay reader's idle timeout
	// (the production goroutine leak), and clearing the WRITE deadline
	// turned a queued writer's bounded timeout into an infinite block.
	// Overriding with a fresh future deadline keeps every in-flight write
	// bounded; the deadline lingers afterwards until the next write's own
	// deadline overrides it (writeConnWithDeadline no longer defer-clears).
	frame := newFrame(cmdHeartRequest, 0)
	_, err := writeFrameWithDeadline(s, frame, time.Now().Add(frameWriteTimeout))
	return err
}

// startHeartbeat launches a periodic heartbeat goroutine that sends
// cmdHeartRequest frames to keep the session alive and detect dead
// connections early.
func (s *session) startHeartbeat() {
	if s.heartbeatInterval <= 0 {
		return
	}
	go func() {
		ticker := time.NewTicker(s.heartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-s.doneCh:
				return
			case <-ticker.C:
				if s.Closed() {
					return
				}
				// No timeout special-case: Probe carries its own deadline, so
				// a timeout is a genuinely stalled connection (or one whose
				// conn died under us) — not a stale-deadline artifact to wipe.
				if err := s.Probe(); err != nil {
					s.Close()
					return
				}
			}
		}
	}()
}

// ActiveStreams returns the number of currently open streams on this session.
func (s *session) ActiveStreams() int {
	return int(s.activeStreams.Load())
}

func (s *session) Close() error {
	if s.closed.CompareAndSwap(false, true) {
		// Unblock any manageSession / removeStream goroutines before taking
		// streamLock so teardown cannot deadlock.
		close(s.doneCh)
		s.streamLock.Lock()
		for i := range s.streams {
			s.streams[i].terminate()
		}
		s.streams = make(map[uint32]*stream)
		s.activeStreams.Store(0)
		s.streamLock.Unlock()
		// No coalescer Flush here: the underlying path may be dead, and a
		// deadline-less Flush would block the raw socket Write until the
		// TCP retransmission timeout (~15min) — this is teardown, not
		// graceful shutdown, so discard unsent bytes and close now.
		// (Conn.Close made the same trade: its internal flush was removed
		// because "a blocked flush must not delay teardown".)
		return s.conn.Close()
	}
	return nil
}

func (s *session) Closed() bool {
	return s.closed.Load()
}

func (s *session) SetPadding(padding *paddingFactory) {
	s.padding.Store(padding)
}

func (s *session) GetPadding() *paddingFactory {
	return s.padding.Load()
}

func (s *session) setUserWriteDeadline(t time.Time) error {
	s.writeDeadlineMu.Lock()
	s.userWriteDeadline = t
	var err error
	if s.activeWriteDeadline.IsZero() {
		err = s.conn.SetWriteDeadline(t)
	}
	s.writeDeadlineMu.Unlock()
	return err
}

func (s *session) updateActiveStreamWriteDeadline(sid uint32, t time.Time) error {
	if sid == 0 {
		return nil
	}
	s.writeDeadlineMu.Lock()
	var err error
	if s.activeWriterSID == sid {
		s.activeWriteDeadline = t
		if !t.IsZero() {
			err = s.conn.SetWriteDeadline(t)
		} else {
			err = s.conn.SetWriteDeadline(s.userWriteDeadline)
		}
	}
	s.writeDeadlineMu.Unlock()
	return err
}

func (s *session) clearDeadlines() {
	_ = s.conn.SetReadDeadline(time.Time{})
	_ = s.setUserWriteDeadline(time.Time{})
}

func (s *session) writeConn(b []byte) (n int, err error) {
	return s.writeConnWithDeadline(b, time.Time{})
}

func (s *session) writeConnWithDeadline(b []byte, deadline time.Time) (n int, err error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	if !deadline.IsZero() && !deadline.After(time.Now()) {
		return 0, os.ErrDeadlineExceeded
	}
	s.connLock.Lock()
	defer s.connLock.Unlock()
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	if !deadline.IsZero() {
		if !deadline.After(time.Now()) {
			return 0, os.ErrDeadlineExceeded
		}
		s.writeDeadlineMu.Lock()
		s.activeWriteDeadline = deadline
		err := s.conn.SetWriteDeadline(deadline)
		if err != nil {
			s.activeWriteDeadline = time.Time{}
			s.writeDeadlineMu.Unlock()
			return 0, err
		}
		s.writeDeadlineMu.Unlock()
		// Always restore the session's tracked caller write deadline before
		// releasing connLock:
		// - If the caller had no write deadline (zero), Probe/FIN's 5s deadline
		//   is cleared so it cannot expire later and kill an active session.
		// - If the caller armed a write deadline (including concurrently while
		//   we held connLock), that exact deadline is preserved rather than
		//   wiped or overwritten.
		defer func() {
			s.writeDeadlineMu.Lock()
			s.activeWriteDeadline = time.Time{}
			_ = s.conn.SetWriteDeadline(s.userWriteDeadline)
			s.writeDeadlineMu.Unlock()
		}()
	}
	return s.writeConnAndFlushLocked(b)
}

// writeConnWithStreamDeadline writes b under connLock while binding the active
// writer to sid so a concurrent stream.SetWriteDeadline(t) on that same stream
// interrupts an in-flight write without disturbing other multiplexed streams.
func (s *session) writeConnWithStreamDeadline(b []byte, sid uint32, getDeadline func() time.Time) (n int, err error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	if dl := getDeadline(); !dl.IsZero() && !dl.After(time.Now()) {
		return 0, os.ErrDeadlineExceeded
	}
	s.connLock.Lock()
	defer s.connLock.Unlock()
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	s.writeDeadlineMu.Lock()
	s.activeWriterSID = sid
	dl := getDeadline()
	if !dl.IsZero() && !dl.After(time.Now()) {
		s.activeWriterSID = 0
		s.writeDeadlineMu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	s.activeWriteDeadline = dl
	if !dl.IsZero() {
		if err := s.conn.SetWriteDeadline(dl); err != nil {
			s.activeWriterSID = 0
			s.activeWriteDeadline = time.Time{}
			s.writeDeadlineMu.Unlock()
			return 0, err
		}
	}
	s.writeDeadlineMu.Unlock()
	defer func() {
		s.writeDeadlineMu.Lock()
		needRestore := !s.activeWriteDeadline.IsZero()
		s.activeWriterSID = 0
		s.activeWriteDeadline = time.Time{}
		if needRestore {
			_ = s.conn.SetWriteDeadline(s.userWriteDeadline)
		}
		s.writeDeadlineMu.Unlock()
	}()
	return s.writeConnAndFlushLocked(b)
}

func (s *session) writeConnAndFlushLocked(b []byte) (n int, err error) {
	if s.writeBroken.Load() {
		if s.writeErr != nil {
			return 0, s.writeErr
		}
		return 0, net.ErrClosed
	}
	n, err = s.writeConnLocked(b)
	if err != nil {
		s.markWriteBrokenLocked(err)
		return n, err
	}
	// Drain the TLS record coalescer so the burst leaves in one socket
	// write. Without this the caller believes the data is out while
	// records sit in the coalescing buffer.
	if s.flusher != nil {
		if ferr := s.flusher.Flush(); ferr != nil {
			s.markWriteBrokenLocked(ferr)
			return n, ferr
		}
	}
	return n, nil
}

func (s *session) markWriteBrokenLocked(err error) {
	if s.writeBroken.CompareAndSwap(false, true) {
		s.writeErr = err
		// On multiplexed sessions, a broken write stream leaves the framed
		// wire desynchronized for all sibling streams; tear down the session
		// asynchronously (outside connLock) so sibling streams fail fast.
		if s.activeStreams.Load() > 0 {
			go s.Close()
		}
	}
}

func (s *session) writeConnLocked(b []byte) (n int, err error) {
	if s.sendPadding {
		pkt := s.pktCounter.Add(1)
		paddingF := s.GetPadding()
		if pkt < paddingF.Stop {
			pktSizes := paddingF.GenerateRecordPayloadSizes(pkt)
			for _, l := range pktSizes {
				remainPayloadLen := len(b)
				if l == CheckMark {
					if remainPayloadLen == 0 {
						break
					}
					continue
				}
				if remainPayloadLen > l {
					wn, err := iout.WriteFull(s.conn, b[:l])
					n += wn
					if err != nil {
						return n, err
					}
					b = b[l:]
				} else if remainPayloadLen > 0 {
					paddingLen := l - remainPayloadLen - headerOverHeadSize
					if paddingLen > 0 {
						if paddingLen > maxFramePayloadSize {
							paddingLen = maxFramePayloadSize
						}
						combined := pool.GetBuffer(len(b) + headerOverHeadSize + paddingLen)
						copy(combined, b)
						fillWasteFrame(combined[len(b):], paddingLen)
						wn, err := iout.WriteFull(s.conn, combined)
						pool.PutBuffer(combined)
						if wn > remainPayloadLen {
							wn = remainPayloadLen
						}
						n += wn
						if err != nil {
							return n, err
						}
					} else {
						wn, err := iout.WriteFull(s.conn, b)
						n += wn
						if err != nil {
							return n, err
						}
					}
					b = nil
				} else {
					if l > maxFramePayloadSize {
						l = maxFramePayloadSize
					}
					padding := pool.GetBuffer(headerOverHeadSize + l)
					fillWasteFrame(padding, l)
					_, err = iout.WriteFull(s.conn, padding)
					pool.PutBuffer(padding)
					if err != nil {
						return n, err
					}
					b = nil
				}
			}
			if len(b) == 0 {
				return n, nil
			}
			n2, err := iout.WriteFull(s.conn, b)
			return n + n2, err
		}
		s.sendPadding = false
	}

	return iout.WriteFull(s.conn, b)
}

func fillWasteFrame(frame []byte, payloadLen int) {
	clear(frame)
	frame[0] = cmdWaste
	binary.BigEndian.PutUint32(frame[1:5], 0)
	binary.BigEndian.PutUint16(frame[5:7], uint16(payloadLen))
}
