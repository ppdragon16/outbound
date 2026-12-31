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

	padding     atomic.Pointer[paddingFactory]
	sendPadding bool
	pktCounter  atomic.Uint32

	seq         uint64
	sid         atomic.Uint32
	closed      atomic.Bool
	writeBroken atomic.Bool
	writeErr    error // guarded by connLock; first write/flush error that set writeBroken
	onIdle      func(*session)
	onClose     func(*session)
	idleSince   time.Time

	// dialLatency is the TCP+TLS handshake duration measured when this
	// session was created. Used to prefer faster sessions during pool
	// selection and to evict slower sessions during cleanup.
	dialLatency time.Duration
}

var heartRequestFrame = [headerOverHeadSize]byte{cmdHeartRequest}

func newSession(conn net.Conn, seq uint64) *session {
	s := &session{
		conn:        conn,
		seq:         seq,
		sendPadding: true,
	}
	s.padding.Store(DefaultPaddingFactory.Load())
	return s
}

func (s *session) newStream(addr string) (*stream, error) {
	var addrBuf [260]byte
	tgtAddr, err := socks.AppendParseAddr(addr, addrBuf[:0])
	if err != nil {
		return nil, err
	}
	return s.newStreamAddr(tgtAddr)
}

func (s *session) newStreamAddr(tgtAddr []byte) (*stream, error) {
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

	sid := s.sid.Add(1)

	// Register the stream before emitting SYN+PSH so an immediate peer reply
	// (e.g. cmdSYNACK/cmdPSH/cmdFIN) processed by run() cannot race ahead of
	// registration and be silently dropped.
	st := newStream(s, sid)
	s.streamLock.Lock()
	if s.closed.Load() {
		s.streamLock.Unlock()
		return nil, net.ErrClosed
	}
	if s.streams == nil {
		s.streams = make(map[uint32]*stream)
	}
	s.streams[sid] = st
	s.activeStreams.Add(1)
	s.streamLock.Unlock()

	if err := s.writeInitialStreamFrames(sid, tgtAddr); err != nil {
		s.Close()
		return nil, err
	}

	return st, nil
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
		settings.data = s.GetPadding().SettingsBytes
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

const udpOverTCPDomain = "sp.v2.udp-over-tcp.arpa"

func (s *session) newPacketStreamAddrPort(ap netip.AddrPort) (*packetStream, error) {
	// Fixed SOCKS5 domain target: [ATypDomain(0x03), len(23), domain(23), port(2)].
	var hdr [2 + len(udpOverTCPDomain) + 2]byte
	hdr[0] = 0x03
	hdr[1] = byte(len(udpOverTCPDomain))
	copy(hdr[2:], udpOverTCPDomain)
	port := ap.Port()
	hdr[2+len(udpOverTCPDomain)] = byte(port >> 8)
	hdr[2+len(udpOverTCPDomain)+1] = byte(port)
	stream, err := s.newStreamAddr(hdr[:])
	if err != nil {
		return nil, err
	}
	return &packetStream{
		stream: stream,
		addr:   ap,
	}, nil
}

func (s *session) newPacketStream(_, packetAddr string) (*packetStream, error) {
	ap, err := netip.ParseAddrPort(packetAddr)
	if err != nil {
		return nil, err
	}
	return s.newPacketStreamAddrPort(ap)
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
	if remaining == 0 && s.onIdle != nil {
		s.onIdle(s)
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
				if _, err := io.CopyN(io.Discard, r, int64(length)); err != nil {
					return err
				}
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
	// deadline is on the conn. writeConnWithDeadline restores the caller's
	// tracked write deadline before releasing connLock.
	_, err := s.writeConnWithDeadline(heartRequestFrame[:], time.Now().Add(frameWriteTimeout))
	return err
}

// probeIfIdle sends a heartbeat frame only if the session is not currently
// holding connLock for an active write. A busy writer already proves liveness
// and avoids blocking the shared Dialer heartbeatLoop on data-plane I/O.
func (s *session) probeIfIdle() error {
	if s.closed.Load() {
		return net.ErrClosed
	}
	if !s.connLock.TryLock() {
		return nil
	}
	defer s.connLock.Unlock()
	if s.closed.Load() {
		return net.ErrClosed
	}
	deadline := time.Now().Add(frameWriteTimeout)
	s.writeDeadlineMu.Lock()
	s.activeWriteDeadline = deadline
	if err := s.conn.SetWriteDeadline(deadline); err != nil {
		s.activeWriteDeadline = time.Time{}
		s.writeDeadlineMu.Unlock()
		return err
	}
	s.writeDeadlineMu.Unlock()
	defer func() {
		s.writeDeadlineMu.Lock()
		s.activeWriteDeadline = time.Time{}
		_ = s.conn.SetWriteDeadline(s.userWriteDeadline)
		s.writeDeadlineMu.Unlock()
	}()
	_, err := s.writeConnAndFlushLocked(heartRequestFrame[:])
	return err
}

// ActiveStreams returns the number of currently open streams on this session.
func (s *session) ActiveStreams() int {
	return int(s.activeStreams.Load())
}

func (s *session) Close() error {
	if s.closed.CompareAndSwap(false, true) {
		s.streamLock.Lock()
		for i := range s.streams {
			s.streams[i].terminate()
		}
		clear(s.streams)
		s.activeStreams.Store(0)
		s.streamLock.Unlock()
		if s.onClose != nil {
			s.onClose(s)
		}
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
// writer to st.id so a concurrent st.SetWriteDeadline(t) on that same stream
// interrupts an in-flight write without disturbing other multiplexed streams.
func (s *session) writeConnWithStreamDeadline(b []byte, st *stream) (n int, err error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	if dl := st.getWriteDeadline(); !dl.IsZero() && !dl.After(time.Now()) {
		return 0, os.ErrDeadlineExceeded
	}
	s.connLock.Lock()
	defer s.connLock.Unlock()
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	s.writeDeadlineMu.Lock()
	s.activeWriterSID = st.id
	dl := st.getWriteDeadline()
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
			var pktSizesBuf [16]int
			pktSizes := paddingF.AppendRecordPayloadSizes(pktSizesBuf[:0], pkt)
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
