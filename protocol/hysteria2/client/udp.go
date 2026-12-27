package client

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	rand "github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/pkg/oops"
	"github.com/daeuniverse/outbound/pool"

	"github.com/daeuniverse/quic-go"

	P "github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/hysteria2/internal/frag"
	"github.com/daeuniverse/outbound/protocol/hysteria2/internal/protocol"
)

const (
	udpMessageChanSize = 128

	// defraggerTimeout is how long an incomplete reassembly may retain its
	// fragments before being abandoned. QUIC datagrams are unreliable, so a
	// lost fragment can never arrive; without a timeout the per-PacketID
	// Defragger (and the pooled buffers it holds) would leak until the
	// session closes.
	defraggerTimeout = 5 * time.Second

	// defraggerSweepInterval bounds how often ReadFromAddrPort scans for
	// abandoned reassemblies, keeping the hot path cheap.
	defraggerSweepInterval = defraggerTimeout
)

type udpConn struct {
	ID        uint32
	ReceiveCh chan []byte

	conn quic.Connection
	sm   *udpSessionManager

	ctx    context.Context
	cancel context.CancelFunc

	// deFraggers reassembles fragmented datagrams by PacketID. Guarded by
	// receiveMu (same as the old single Defragger's Feed/Close).
	deFraggers    map[uint16]*frag.Defragger
	hasDeFraggers atomic.Bool
	// lastSweep bounds how often ReadFromAddrPort scans deFraggers for
	// abandoned reassemblies. Guarded by receiveMu.
	lastSweep time.Time

	receiveMu    sync.Mutex
	readDeadline P.Deadline

	// closeMu serializes Close() draining ReceiveCh against feed() enqueuing
	// datagrams that loaded this conn from sm.connMap just before Delete().
	closeMu sync.Mutex
	closed  bool

	// writeScratch is a session-private serialization buffer, grown once to
	// MaxUDPSize and released on Close, so the UDP send path no longer takes
	// a Get/Put round trip from the shared pool per datagram. Guarded by
	// writeMu (including the release in Close: handing the buffer back while
	// a writer still holds it would let an unrelated pooled user receive
	// memory that is being written).
	writeScratch []byte
	writeMu      sync.Mutex

	// hdrMu + hdrBuf serialize prefix-send header encoding (and fragmented
	// datagram emission) without escaping a per-packet [80]byte array onto
	// the heap through the datagramPrefixSender interface. Kept separate from
	// writeMu so Close() (which only releases writeScratch) never blocks on
	// a stalled SendDatagramWithPrefix.
	hdrMu  sync.Mutex
	hdrBuf [80]byte
}

func (u *udpConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, ap, err := u.ReadFromAddrPort(p)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

func (u *udpConn) ReadFromAddrPort(p []byte) (n int, ap netip.AddrPort, err error) {
	var msg protocol.UDPMessage
	for {
		// Opportunistically abandon reassemblies whose fragments never
		// completed (a fragment was lost). Bounded to defraggerSweepInterval.
		// Fast-path skips lock and time.Now() when no fragments are pending.
		if u.hasDeFraggers.Load() {
			u.receiveMu.Lock()
			if len(u.deFraggers) > 0 {
				if now := time.Now(); now.Sub(u.lastSweep) >= defraggerSweepInterval {
					u.lastSweep = now
					u.sweepDeFraggers(now)
				}
			}
			u.receiveMu.Unlock()
		}

		select {
		case <-u.ctx.Done():
			return 0, netip.AddrPort{}, io.ErrClosedPipe
		case <-u.readDeadline.Wait():
			return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
		default:
		}
		select {
		case <-u.ctx.Done():
			return 0, netip.AddrPort{}, io.ErrClosedPipe
		case <-u.readDeadline.Wait():
			return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
		case datagram, ok := <-u.ReceiveCh:
			if !ok {
				return 0, netip.AddrPort{}, io.EOF
			}
			if err := protocol.ParseUDPMessage(datagram, &msg); err != nil {
				u.sm.conn.ReleaseDatagram(datagram)
				continue
			}
			msg.DataBuf = datagram // set after Parse; it resets to nil
			if msg.FragCount <= 1 {
				if len(p) < len(msg.Data) {
					// The datagram is consumed either way; a short caller
					// buffer must surface as the datagram-dropped contract
					// (io.ErrShortBuffer as its cause), not as a silently
					// truncated packet or a session error.
					u.sm.conn.ReleaseDatagram(datagram)
					return 0, msg.AddrPort, netproxy.DatagramDropped(io.ErrShortBuffer)
				}
				// Single fragment: copy and release immediately.
				n = copy(p, msg.Data)
				u.sm.conn.ReleaseDatagram(datagram)
				return n, msg.AddrPort, nil
			}
			// Fragmented: reassemble by PacketID. Each PacketID gets its own
			// Defragger, so interleaved fragments of different packets do not
			// discard each other (unlike the old single-slot Defragger).
			u.receiveMu.Lock()
			if u.ctx.Err() != nil {
				u.receiveMu.Unlock()
				u.sm.conn.ReleaseDatagram(datagram)
				return 0, netip.AddrPort{}, io.ErrClosedPipe
			}
			n, ok, ferr := u.feedDefrag(&msg, p)
			u.receiveMu.Unlock()
			if !ok {
				continue
			}
			if ferr != nil {
				return 0, msg.AddrPort, netproxy.DatagramDropped(ferr)
			}
			return n, msg.AddrPort, nil
		}
	}
}

// feedDefrag feeds a fragment to its per-PacketID Defragger, creating one on
// first use and abandoning (releasing) it once defraggerTimeout elapses without
// completion. Caller must hold receiveMu.
func (u *udpConn) feedDefrag(m *protocol.UDPMessage, p []byte) (int, bool, error) {
	now := time.Now()
	d := u.deFraggers[m.PacketID]
	if d == nil {
		if u.deFraggers == nil {
			u.deFraggers = make(map[uint16]*frag.Defragger, 2)
		}
		d = frag.GetDefragger(u.sm.releaseFn())
		d.ExpiresAt = now.Add(defraggerTimeout)
		u.deFraggers[m.PacketID] = d
	} else if now.After(d.ExpiresAt) {
		// Previous reassembly was abandoned (a fragment was lost); replace
		// the stale Defragger, releasing its retained buffers.
		d.Put()
		d = frag.GetDefragger(u.sm.releaseFn())
		d.ExpiresAt = now.Add(defraggerTimeout)
		u.deFraggers[m.PacketID] = d
	}
	n, assembled, err := d.Feed(m, p)
	if assembled {
		delete(u.deFraggers, m.PacketID)
		d.Put()
	}
	u.hasDeFraggers.Store(len(u.deFraggers) > 0)
	return n, assembled, err
}

// sweepDeFraggers releases and removes abandoned reassemblies. Caller must
// hold receiveMu.
func (u *udpConn) sweepDeFraggers(now time.Time) {
	for pktID, d := range u.deFraggers {
		if now.After(d.ExpiresAt) {
			d.Put()
			delete(u.deFraggers, pktID)
		}
	}
	u.hasDeFraggers.Store(len(u.deFraggers) > 0)
}

// releaseDeFraggers releases every in-flight reassembly. Called on Close so
// pooled buffers are returned even if the read loop is never resumed.
func (u *udpConn) releaseDeFraggers() {
	for pktID, d := range u.deFraggers {
		d.Put()
		delete(u.deFraggers, pktID)
	}
	u.hasDeFraggers.Store(false)
}

func (u *udpConn) WriteTo(b []byte, addr net.Addr) (n int, err error) {
	ap, aErr := P.ToAddrPort(addr)
	if aErr != nil {
		return 0, aErr
	}
	return u.WriteToAddrPort(b, ap)
}

type datagramPrefixSender interface {
	SendDatagramWithPrefix(prefix, p []byte) error
}

func (u *udpConn) sendMessagePrefixLocked(ps datagramPrefixSender, msg protocol.UDPMessage) error {
	if hdrLen := msg.SerializeHeader(u.hdrBuf[:]); hdrLen > 0 {
		err := ps.SendDatagramWithPrefix(u.hdrBuf[:hdrLen], msg.Data)
		if errors.Is(err, quic.ErrDatagramQueueFullTimeout) {
			u.retireStalledConnection()
		}
		return err
	}
	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	if u.ctx.Err() != nil {
		return io.ErrClosedPipe
	}
	if len(u.writeScratch) < protocol.MaxUDPSize {
		if u.writeScratch != nil {
			pool.PutBuffer(u.writeScratch)
		}
		u.writeScratch = pool.GetBuffer(protocol.MaxUDPSize)
	}
	return u.WritePacket(u.writeScratch, msg)
}

func (u *udpConn) sendFragmentedPrefixLocked(ps datagramPrefixSender, msg protocol.UDPMessage, maxLen int) error {
	hdrLen := msg.HeaderSize()
	if maxLen <= hdrLen {
		return netproxy.DatagramDropped(oops.Wrapf(errors.New("datagram max size smaller than header"), "failed to fragment datagram"))
	}
	chunkMax := maxLen - hdrLen
	data := msg.Data
	fragCount := (len(data) + chunkMax - 1) / chunkMax
	if fragCount > 255 {
		return netproxy.DatagramDropped(oops.Wrapf(errors.New("too many fragments"), "failed to fragment datagram"))
	}
	msg.FragCount = uint8(fragCount)
	for i := range fragCount {
		start := i * chunkMax
		end := min(start+chunkMax, len(data))
		fMsg := msg
		fMsg.FragID = uint8(i)
		fMsg.Data = data[start:end]
		err := u.sendMessagePrefixLocked(ps, fMsg)
		if err != nil {
			if i == 0 {
				if errTooLarge2, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok && int(errTooLarge2.MaxDataLen) < maxLen {
					retryMsg := msg
					retryMsg.PacketID = uint16(rand.Intn(0xFFFF)) + 1
					return u.sendFragmentedPrefixLocked(ps, retryMsg, int(errTooLarge2.MaxDataLen))
				}
			}
			if _, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
				return netproxy.DatagramDropped(oops.Wrapf(err, "failed to send fragment"))
			}
			return oops.Wrapf(err, "failed to send fragment")
		}
	}
	return nil
}

func (u *udpConn) WriteToAddrPort(b []byte, ap netip.AddrPort) (n int, err error) {
	addr := ap.Addr().Unmap()
	if !addr.IsValid() {
		return 0, netproxy.DatagramDropped(errors.New("hysteria2: invalid UDP destination address"))
	}
	ap = netip.AddrPortFrom(addr, ap.Port())
	msg := protocol.UDPMessage{
		SessionID: u.ID,
		PacketID:  0,
		FragID:    0,
		FragCount: 1,
		AddrPort:  ap,
		Data:      b,
	}
	if ps, ok := u.conn.(datagramPrefixSender); ok {
		u.hdrMu.Lock()
		defer u.hdrMu.Unlock()
		if u.ctx.Err() != nil {
			return 0, io.ErrClosedPipe
		}
		err = u.sendMessagePrefixLocked(ps, msg)
		if errTooLarge, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
			msg.PacketID = uint16(rand.Intn(0xFFFF)) + 1
			if ferr := u.sendFragmentedPrefixLocked(ps, msg, int(errTooLarge.MaxDataLen)); ferr != nil {
				return 0, ferr
			}
			return len(b), nil
		}
		if err != nil {
			return 0, oops.Wrapf(err, "failed to SendDatagram")
		}
		return len(b), nil
	}
	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	// Check ctx inside writeMu so a Close() racing this write (which cancels
	// ctx before acquiring writeMu to free writeScratch) cannot leave a freshly
	// allocated writeScratch orphaned in this conn.
	if u.ctx.Err() != nil {
		return 0, io.ErrClosedPipe
	}
	if len(u.writeScratch) < protocol.MaxUDPSize {
		if u.writeScratch != nil {
			pool.PutBuffer(u.writeScratch)
		}
		u.writeScratch = pool.GetBuffer(protocol.MaxUDPSize)
	}
	buf := u.writeScratch
	err = u.WritePacket(buf, msg)
	errTooLarge, ok := errors.AsType[*quic.DatagramTooLargeError](err)
	if ok {
		maxLen := int(errTooLarge.MaxDataLen)
		msg.PacketID = uint16(rand.Intn(0xFFFF)) + 1
		fMsgs, fragErr := frag.FragUDPMessage(msg, maxLen)
		if fragErr != nil {
			return 0, netproxy.DatagramDropped(oops.Wrapf(fragErr, "failed to fragment datagram"))
		}
		for i, fMsg := range fMsgs {
			err := u.WritePacket(buf, fMsg)
			if err != nil {
				// If the initial DatagramTooLargeError came from our 4096B
				// scratch buffer (msg.Serialize < 0), fMsgs[0] can still exceed
				// the real QUIC path MTU. Re-fragment once using the smaller
				// QUIC MaxDataLen with a fresh PacketID.
				if i == 0 {
					if errTooLarge2, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok && int(errTooLarge2.MaxDataLen) < maxLen {
						msg.PacketID = uint16(rand.Intn(0xFFFF)) + 1
						fMsgs2, fragErr2 := frag.FragUDPMessage(msg, int(errTooLarge2.MaxDataLen))
						if fragErr2 != nil {
							return 0, netproxy.DatagramDropped(oops.Wrapf(fragErr2, "failed to fragment datagram"))
						}
						for _, fMsg2 := range fMsgs2 {
							if err2 := u.WritePacket(buf, fMsg2); err2 != nil {
								if _, ok := errors.AsType[*quic.DatagramTooLargeError](err2); ok {
									return 0, netproxy.DatagramDropped(oops.Wrapf(err2, "failed to send fragment"))
								}
								return 0, oops.Wrapf(err2, "failed to send fragment")
							}
						}
						return len(b), nil
					}
				}
				if _, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
					return 0, netproxy.DatagramDropped(oops.Wrapf(err, "failed to send fragment"))
				}
				return 0, oops.Wrapf(err, "failed to send fragment")
			}
		}
		return len(b), nil
	}
	if err != nil {
		return 0, oops.Wrapf(err, "failed to SendDatagram")
	}
	return len(b), nil
}

func (u *udpConn) WritePacket(buf []byte, msg protocol.UDPMessage) error {
	msgN := msg.Serialize(buf)
	if msgN < 0 {
		return &quic.DatagramTooLargeError{MaxDataLen: int64(len(buf))}
	}
	err := u.conn.SendDatagram(buf[:msgN])
	if errors.Is(err, quic.ErrDatagramQueueFullTimeout) {
		u.retireStalledConnection()
	}
	return err
}

// retireStalledConnection closes the connection after its datagram send queue
// stayed full with nothing dequeued for the whole queue timeout: the transport
// is stalled, not merely backpressured. Retiring it makes this and every other
// in-flight write fail fast (with the connection's close error) instead of
// blocking another timeout each, and turns Client.Alive() false so dae re-dials
// promptly.
//
// The close runs on its own goroutine, and only once per connection: the caller
// has just waited out the queue timeout and must not be parked again, and
// CloseWithError waits for the connection's run loop — which itself waits for a
// socket write that may be stuck when this fires. Closing once also keeps a
// burst of timed-out writes from leaving a goroutine each behind.
func (u *udpConn) retireStalledConnection() {
	if u.sm != nil && !u.sm.retiring.CompareAndSwap(false, true) {
		return
	}
	go func() {
		_ = u.conn.CloseWithError(closeErrCodeProtocolError, "datagram send queue full: timed out")
	}()
}

func (u *udpConn) Close() error {
	u.readDeadline.Close()
	u.cancel()
	u.sm.connMap.Delete(u.ID)
	u.receiveMu.Lock()
	u.releaseDeFraggers()
	u.receiveMu.Unlock()
	// Drain datagrams still queued for this session and release them back to
	// quic-go. Holding closeMu while setting closed=true and draining
	// serializes against any feed() that loaded this conn from connMap before
	// Delete() above, so no datagram buffer can be enqueued after draining.
	u.closeMu.Lock()
	u.closed = true
	for {
		select {
		case buf := <-u.ReceiveCh:
			u.sm.conn.ReleaseDatagram(buf)
		default:
			goto drained
		}
	}
drained:
	u.closeMu.Unlock()
	u.writeMu.Lock()
	if u.writeScratch != nil {
		pool.PutBuffer(u.writeScratch)
		u.writeScratch = nil
	}
	u.writeMu.Unlock()
	return nil
}

func (u *udpConn) SetDeadline(t time.Time) error {
	return oops.Join(u.SetReadDeadline(t), u.SetWriteDeadline(t))
}

func (u *udpConn) SetReadDeadline(t time.Time) error {
	u.readDeadline.Set(t)
	return nil
}

// QUIC raw datagram can block on a full send queue, but only up to
// quic-go's datagramSendQueueFullTimeout; after that it returns
// ErrDatagramQueueFullTimeout and WritePacket retires the connection.
func (u *udpConn) SetWriteDeadline(t time.Time) error {
	return nil
}

func (u *udpConn) LocalAddr() net.Addr {
	return u.conn.LocalAddr()
}

type udpSessionManager struct {
	conn quic.Connection

	connMap sync.Map // map[uint32]*udpConn
	nextID  atomic.Uint32

	// retiring makes the stalled-connection retire fire once per connection:
	// the first write that hits the datagram queue timeout closes it, and the
	// concurrent ones return their error without piling on close attempts.
	retiring atomic.Bool

	ctx    context.Context
	cancel context.CancelFunc

	// releaseQuicBufFn caches the Defragger release closure once per manager
	// so feedDefrag avoids allocating a method value per fragmented packet.
	releaseQuicBufFn func([]byte)
}

func newUDPSessionManager(conn quic.Connection) *udpSessionManager {
	ctx, cancel := context.WithCancel(context.Background())
	m := &udpSessionManager{
		conn:   conn,
		ctx:    ctx,
		cancel: cancel,
	}
	m.releaseQuicBufFn = m.releaseQuicBuf
	// Single receive goroutine on purpose. The per-session Defragger is
	// single-slot (one PacketID at a time) and assumes fragments arrive in
	// wire order: a parallel demux reorders datagram delivery, which (a) makes
	// fragments of different packets interleave and get discarded, and (b)
	// reorders non-fragmented datagrams beyond QUIC's kPacketThreshold (3),
	// triggering spurious loss at the inner QUIC sender. Do not parallelize
	// this loop without first making the Defragger reassemble by PacketID.
	go m.run()
	return m
}

func (m *udpSessionManager) run() error {
	for {
		datagram, err := m.conn.ReceiveDatagram(m.ctx)
		if err != nil {
			m.Close()
			return err
		}
		m.feed(datagram)
	}
}

// releaseQuicBuf is the Defragger release hook: fragment buffers alias
// quic-go datagram storage and must go back to quic-go's pool.
func (m *udpSessionManager) releaseQuicBuf(b []byte) {
	m.conn.ReleaseDatagram(b)
}

func (m *udpSessionManager) releaseFn() func([]byte) {
	if m.releaseQuicBufFn != nil {
		return m.releaseQuicBufFn
	}
	return m.releaseQuicBuf
}

func (m *udpSessionManager) Close() {
	m.cancel()
}

func (m *udpSessionManager) IsClosed() bool {
	return m.ctx.Err() != nil
}

func (m *udpSessionManager) feed(datagram []byte) {
	if len(datagram) < 9 {
		// Invalid message, this is fine - just wait for the next.
		// Release the pooled buffer now: nobody will consume it.
		m.conn.ReleaseDatagram(datagram)
		return
	}
	conn, ok := m.connMap.Load(binary.BigEndian.Uint32(datagram))
	if !ok {
		// Ignore message from unknown session
		m.conn.ReleaseDatagram(datagram)
		return
	}

	// Zero-copy: the quic-go datagram buffer itself travels down the
	// channel, and the consumer releases it back to quic-go's datagram pool
	// via ReleaseDatagram when done. (Previously the datagram was memcpy'd
	// into a pool buffer to release the quic buffer early — one full-packet
	// copy per datagram on the hot path.)
	u := conn.(*udpConn)
	u.closeMu.Lock()
	if u.closed {
		u.closeMu.Unlock()
		m.conn.ReleaseDatagram(datagram)
		return
	}
	select {
	case u.ReceiveCh <- datagram:
		// OK
	default:
		// Channel full, drop the message.
		m.conn.ReleaseDatagram(datagram)
	}
	u.closeMu.Unlock()
}

// NewUDP creates a new UDP session.
func (m *udpSessionManager) NewUDP() (net.PacketConn, error) {
	if m.IsClosed() {
		return nil, net.ErrClosed
	}
	id := m.nextID.Add(1)

	ctx, cancel := context.WithCancel(m.ctx)
	conn := &udpConn{
		ID:           id,
		ReceiveCh:    make(chan []byte, udpMessageChanSize),
		conn:         m.conn,
		sm:           m,
		ctx:          ctx,
		cancel:       cancel,
		readDeadline: P.MakeDeadline(),
	}
	m.connMap.Store(id, conn)

	return conn, nil
}
