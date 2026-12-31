package tuic

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/tuic/common"
	"github.com/daeuniverse/quic-go"
)

type Packets struct {
	mu       sync.Mutex
	ch       chan *Packet
	closed   atomic.Bool
	chClosed bool
}

func NewPackets(cap int) *Packets {
	return &Packets{
		ch: make(chan *Packet, cap),
	}
}

func (p *Packets) PushBack(packet *Packet) {
	p.mu.Lock()
	if p.closed.Load() {
		p.mu.Unlock()
		packet.Release()
		return
	}
	select {
	case p.ch <- packet:
	default:
		// Channel full: drop the packet and release all resources.
		// QUIC flow control backpressures the sender.
		packet.Release()
	}
	p.mu.Unlock()
}

func (p *Packets) PopFrontBlock() (packet *Packet, closed bool) {
	packet, ok := <-p.ch
	if !ok {
		return nil, true
	}
	return packet, false
}

func (p *Packets) PopFrontWait(deadlineCh <-chan struct{}) (packet *Packet, closed, timedOut bool) {
	select {
	case <-deadlineCh:
		return nil, false, true
	default:
	}
	select {
	case packet, ok := <-p.ch:
		if !ok {
			return nil, true, false
		}
		return packet, false, false
	case <-deadlineCh:
		return nil, false, true
	}
}

// CloseProducer marks the queue closed for further writes without discarding
// already-buffered packets, so readers can drain packets received right before
// the underlying QUIC connection closed.
func (p *Packets) CloseProducer() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed.Store(true)
	if !p.chClosed {
		p.chClosed = true
		close(p.ch)
	}
}

func (p *Packets) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed.Store(true)
	if !p.chClosed {
		p.chClosed = true
		close(p.ch)
	}
	// Drain any remaining buffered packets so pool-backed resources are returned.
	// Reading from a closed buffered channel is safe alongside concurrent
	// PopFrontBlock/PopFrontWait readers; each packet is delivered at most once.
	for pkt := range p.ch {
		if pkt != nil {
			pkt.Release()
		}
	}
	return nil
}

type quicStreamPacketConn struct {
	mu sync.Mutex

	// targetAddrPort is the fixed datagram destination, parsed once at
	// association creation so net.Conn-form Write() does not re-parse the
	// target string per packet (H4).
	targetAddrPort netip.AddrPort

	connId          uint16
	quicConn        quic.Connection
	incomingPackets *Packets

	udpRelayMode          common.UdpRelayMode
	maxUdpRelayPacketSize int

	deferQuicConnFn func(quicConn quic.Connection, err error)
	closeDeferFn    func()
	client          *clientImpl

	closeOnce sync.Once
	closeErr  error
	// closed is read from the send path (WriteToAddrPort) and written by
	// Close, so it must be atomic; a plain bool is a data race.
	closed atomic.Bool

	// writeScratch is a conn-private serialization buffer (H3): grown to
	// this association's peak frame size and reused, avoiding a shared-pool
	// round trip per datagram. Guarded by writeMu; nilled on close.
	writeScratch []byte
	hdrBuf       [32]byte
	writeMu      sync.Mutex

	// deFraggers reassembles fragmented packets by PKT_ID. Guarded by
	// deFraggerMu so Close() can release incomplete fragments even if
	// ReadFromAddrPort never resumes.
	deFraggerMu   sync.Mutex
	deFraggers    map[uint16]*deFragger
	hasDeFraggers atomic.Bool
	lastSweep     time.Time

	readDeadline  protocol.Deadline
	writeDeadline protocol.Deadline
}

// growScratch ensures the conn-private serialization buffer holds at least
// need bytes, recycling the old buffer back to the pool when growing. The
// scratch lives for the association's lifetime (Get on first grow, Put on
// close), so the pool round trip is per association, not per datagram.
// Caller must hold writeMu.
func (q *quicStreamPacketConn) growScratch(need int) {
	if len(q.writeScratch) >= need {
		return
	}
	if q.writeScratch != nil {
		pool.PutBuffer(q.writeScratch)
	}
	buf := pool.GetBuffer(need)
	q.writeScratch = buf[:cap(buf)]
}

func (q *quicStreamPacketConn) Close() error {
	q.closeOnce.Do(func() {
		q.closed.Store(true)
		q.closeErr = q.close()
	})
	return q.closeErr
}

func (q *quicStreamPacketConn) close() (err error) {
	q.readDeadline.Close()
	q.writeDeadline.Close()

	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closeDeferFn != nil {
		defer q.closeDeferFn()
	} else if q.client != nil {
		defer func() {
			q.client.udpIncomingPacketsMap.LoadAndDelete(q.connId)
		}()
	}
	if q.deferQuicConnFn != nil {
		defer func() {
			q.deferQuicConnFn(q.quicConn, err)
		}()
	} else if q.client != nil {
		defer func() {
			q.client.deferQuicConn(q.quicConn, err)
		}()
	}
	if q.incomingPackets != nil {
		// Close the queue BEFORE the Dissociate so blocked PopFrontBlock
		// callers unblock immediately instead of leaking.
		pkts := q.incomingPackets
		q.incomingPackets = nil
		pkts.Close()
		q.releaseDeFraggers()

		// Return the conn-private write scratch (H3) to the pool. This must
		// take writeMu: a concurrent WriteToAddrPort may still be
		// serializing into the buffer, and handing it back to the shared
		// pool while a writer holds it lets an unrelated pooled user (for
		// example the v5 AUTH frame's PooledBuffer) receive memory that is
		// still being written - which the server answers with
		// CloseWithError(0, "") after a token mismatch.
		q.writeMu.Lock()
		if q.writeScratch != nil {
			pool.PutBuffer(q.writeScratch)
			q.writeScratch = nil
		}
		q.writeMu.Unlock()

		// Best-effort: tell the server to release this UDP association.
		// If it fails (stream limit, dead conn, etc.), the server
		// will eventually timeout the association on its own.
		// Dissociate wire format: [VER(1)][TYPE(1)][ASSOC_ID(2)].
		q.writeMu.Lock()
		hdr := q.hdrBuf[:4]
		hdr[0] = Ver5
		hdr[1] = byte(DissociateType)
		hdr[2] = byte(q.connId >> 8)
		hdr[3] = byte(q.connId)
		var dissociateBuf [4]byte
		copy(dissociateBuf[:], hdr)
		q.writeMu.Unlock()
		stream, e := q.quicConn.OpenUniStream()
		if e != nil {
			return // non-fatal
		}
		if _, e = stream.Write(dissociateBuf[:]); e != nil {
			return // non-fatal
		}
		_ = stream.Close()
	}
	return
}

func (q *quicStreamPacketConn) SetDeadline(t time.Time) error {
	if q.closed.Load() {
		return net.ErrClosed
	}
	q.readDeadline.Set(t)
	q.writeDeadline.Set(t)
	return nil
}

func (q *quicStreamPacketConn) SetReadDeadline(t time.Time) error {
	if q.closed.Load() {
		return net.ErrClosed
	}
	q.readDeadline.Set(t)
	return nil
}

func (q *quicStreamPacketConn) SetWriteDeadline(t time.Time) error {
	if q.closed.Load() {
		return net.ErrClosed
	}
	q.writeDeadline.Set(t)
	return nil
}

// tuicAddrToAddrPort validates that a TUIC Address carries a literal IPv4 or
// IPv6 address (rejecting AtypDomainName, whose length-prefixed 3B/15B names
// would otherwise alias 4B/16B IP slices).
func tuicAddrToAddrPort(a *Address) (netip.AddrPort, bool) {
	if a == nil {
		return netip.AddrPort{}, false
	}
	switch a.TYPE {
	case AtypIPv4:
		if len(a.ADDR) != 4 {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(a.ADDR)), a.PORT), true
	case AtypIPv6:
		if len(a.ADDR) != 16 {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(a.ADDR)), a.PORT), true
	default:
		return netip.AddrPort{}, false
	}
}

// ReadFrom implements net.PacketConn. Thin wrapper around ReadFromAddrPort.
func (q *quicStreamPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, ap, err := q.ReadFromAddrPort(p)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

// WriteTo implements net.PacketConn. Thin wrapper around WriteToAddrPort.
func (q *quicStreamPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	ap, err := protocol.ToAddrPort(addr)
	if err != nil {
		return 0, err
	}
	return q.WriteToAddrPort(p, ap)
}

// ReadFromAddrPort reads a packet and returns the source as netip.AddrPort.
func (q *quicStreamPacketConn) ReadFromAddrPort(p []byte) (n int, ap netip.AddrPort, err error) {
	q.mu.Lock()
	incomingPackets := q.incomingPackets
	q.mu.Unlock()
	if incomingPackets != nil {
		for {
			q.sweepDeFraggersIfDue()
			dlCh := q.readDeadline.Wait()
			packet, closed, timedOut := incomingPackets.PopFrontWait(dlCh)
			if timedOut {
				err = os.ErrDeadlineExceeded
				return
			}
			if closed {
				q.releaseDeFraggers()
				err = net.ErrClosed
				return
			}
			if packet.FRAG_TOTAL <= 1 {
				if len(packet.DATA) > len(p) {
					packet.Release()
					return 0, netip.AddrPort{}, netproxy.DatagramDropped(io.ErrShortBuffer)
				}
				var ok bool
				if ap, ok = tuicAddrToAddrPort(&packet.ADDR); !ok {
					packet.Release()
					return 0, netip.AddrPort{}, netproxy.DatagramDropped(errors.New("tuic: invalid UDP source address"))
				}
				n = copy(p, packet.DATA)
				packet.Release()
				return
			}
			if packet.FRAG_ID >= packet.FRAG_TOTAL {
				packet.Release()
				continue
			}
			q.deFraggerMu.Lock()
			if q.closed.Load() {
				q.deFraggerMu.Unlock()
				packet.Release()
				err = net.ErrClosed
				return
			}
			var d *deFragger
			if v, ok := q.deFraggers[packet.PKT_ID]; ok {
				d = v
				if time.Now().After(d.expiresAt) {
					// Previous reassembly was abandoned (a fragment was
					// lost); start over with this fragment.
					d.releaseAll()
					d.expiresAt = time.Now().Add(deFraggerTimeout)
				}
			} else {
				if q.deFraggers == nil {
					q.deFraggers = make(map[uint16]*deFragger, 2)
				}
				d = getDeFragger()
				d.expiresAt = time.Now().Add(deFraggerTimeout)
				q.deFraggers[packet.PKT_ID] = d
				q.hasDeFraggers.Store(true)
			}
			var assembled bool
			if n, ap, assembled, err = d.Feed(packet, p); assembled {
				delete(q.deFraggers, packet.PKT_ID)
				if len(q.deFraggers) == 0 {
					q.hasDeFraggers.Store(false)
				}
				q.deFraggerMu.Unlock()
				putDeFragger(d)
				return
			}
			q.deFraggerMu.Unlock()
		}
	} else {
		err = net.ErrClosed
	}
	return
}

// sweepDeFraggersIfDue releases abandoned reassemblies whose fragments never
// completed (a fragment was lost). Runs at most once per deFraggerSweepInterval.
func (q *quicStreamPacketConn) sweepDeFraggersIfDue() {
	if !q.hasDeFraggers.Load() {
		return
	}
	q.deFraggerMu.Lock()
	defer q.deFraggerMu.Unlock()
	if len(q.deFraggers) == 0 {
		q.hasDeFraggers.Store(false)
		return
	}
	now := time.Now()
	if now.Sub(q.lastSweep) < deFraggerSweepInterval {
		return
	}
	q.lastSweep = now
	for pktID, d := range q.deFraggers {
		if now.After(d.expiresAt) {
			d.releaseAll()
			delete(q.deFraggers, pktID)
			putDeFragger(d)
		}
	}
	if len(q.deFraggers) == 0 {
		q.hasDeFraggers.Store(false)
	}
}

// releaseDeFraggers releases every in-flight reassembly. Called both when
// Close() runs and when ReadFromAddrPort observes closure so pooled buffers
// are always returned even if the read loop never resumes.
func (q *quicStreamPacketConn) releaseDeFraggers() {
	q.deFraggerMu.Lock()
	defer q.deFraggerMu.Unlock()
	for pktID, d := range q.deFraggers {
		d.releaseAll()
		putDeFragger(d)
		delete(q.deFraggers, pktID)
	}
	q.hasDeFraggers.Store(false)
}

// WriteToAddrPort writes a packet to the given netip.AddrPort.
func (q *quicStreamPacketConn) WriteToAddrPort(p []byte, ap netip.AddrPort) (n int, err error) {
	if !ap.Addr().IsValid() {
		return 0, errors.New("tuic: invalid destination address")
	}
	if len(p) > 0xffff { // uint16 max
		return 0, netproxy.DatagramDropped(&quic.DatagramTooLargeError{MaxDataLen: 0xffff})
	}
	if q.closed.Load() {
		return 0, net.ErrClosed
	}
	select {
	case <-q.writeDeadline.Wait():
		return 0, os.ErrDeadlineExceeded
	default:
	}
	// Serialize into the conn-private scratch (H3): one pooled-buffer round
	// trip per datagram removed. Guarded by writeMu.
	q.writeMu.Lock()
	defer q.writeMu.Unlock()
	// Recheck closed and deadline under writeMu BEFORE arming deferQuicConnFn
	// so local association close/timeout never tears down the shared QUIC conn.
	if q.closed.Load() {
		return 0, net.ErrClosed
	}
	select {
	case <-q.writeDeadline.Wait():
		return 0, os.ErrDeadlineExceeded
	default:
	}
	if q.deferQuicConnFn != nil {
		defer func() {
			q.deferQuicConnFn(q.quicConn, err)
		}()
	} else if q.client != nil {
		defer func() {
			q.client.deferQuicConn(q.quicConn, err)
		}()
	}
	pktId := uint16(fastrand.Uint32())
	switch q.udpRelayMode {
	case common.QUIC:
		q.growScratch(PacketOverHead + len(p))
		buf := writePacketBufInto(q.writeScratch, q.connId, pktId, 1, 0, p, ap)
		stream, err := q.quicConn.OpenUniStream()
		if err != nil {
			return 0, err
		}
		defer stream.Close()
		_, err = stream.Write(buf)
		if err != nil {
			return 0, err
		}
	default: // native
		ps, hasPrefix := q.quicConn.(datagramPrefixSender)
		if len(p)+PacketOverHead > q.maxUdpRelayPacketSize {
			fragSize := q.maxUdpRelayPacketSize - PacketOverHead
			scratch := q.writeScratch
			if hasPrefix {
				scratch = q.hdrBuf[:]
			} else if fragSize > 0 {
				q.growScratch(PacketOverHead + fragSize)
				scratch = q.writeScratch
			}
			err = fragWriteNativeInto(q.quicConn, scratch, q.connId, pktId, ap, p, fragSize)
			if tooLarge, ok := err.(*quic.DatagramTooLargeError); ok {
				newFragSize := int(tooLarge.MaxDataLen) - PacketOverHead
				if newFragSize > 0 && newFragSize < fragSize {
					pktId = uint16(fastrand.Uint32())
					if !hasPrefix {
						q.growScratch(PacketOverHead + newFragSize)
						scratch = q.writeScratch
					}
					err = fragWriteNativeInto(q.quicConn, scratch, q.connId, pktId, ap, p, newFragSize)
				}
				if _, stillTooLarge := err.(*quic.DatagramTooLargeError); stillTooLarge {
					err = netproxy.DatagramDropped(err)
				}
			}
			if err != nil {
				return 0, err
			}
		} else if hasPrefix {
			hdr := writePacketHeaderInto(q.hdrBuf[:], q.connId, pktId, 1, 0, uint16(len(p)), ap)
			err = ps.SendDatagramWithPrefix(hdr, p)
			if tooLarge, ok := err.(*quic.DatagramTooLargeError); ok {
				fragSize := int(tooLarge.MaxDataLen) - PacketOverHead
				err = fragWriteNativeInto(q.quicConn, q.hdrBuf[:], q.connId, pktId, ap, p, fragSize)
				if _, stillTooLarge := err.(*quic.DatagramTooLargeError); stillTooLarge {
					err = netproxy.DatagramDropped(err)
				}
			}
			if err != nil {
				return 0, err
			}
		} else {
			q.growScratch(PacketOverHead + len(p))
			buf := writePacketBufInto(q.writeScratch, q.connId, pktId, 1, 0, p, ap)
			err = q.quicConn.SendDatagram(buf)
			// SendDatagram returns *DatagramTooLargeError directly (unwrapped);
			// use a type assertion instead of errors.As to avoid the per-send
			// interface-boxing allocation that errors.As(err, &target) incurs.
			if tooLarge, ok := err.(*quic.DatagramTooLargeError); ok {
				fragSize := int(tooLarge.MaxDataLen) - PacketOverHead
				if fragSize > 0 {
					q.growScratch(PacketOverHead + fragSize)
				}
				err = fragWriteNativeInto(q.quicConn, q.writeScratch, q.connId, pktId, ap, p, fragSize)
				if _, stillTooLarge := err.(*quic.DatagramTooLargeError); stillTooLarge {
					err = netproxy.DatagramDropped(err)
				}
			}
			if err != nil {
				return 0, err
			}
		}
	}
	n = len(p)

	return
}

func (q *quicStreamPacketConn) LocalAddr() net.Addr {
	return q.quicConn.LocalAddr()
}

func (conn *quicStreamPacketConn) Read(b []byte) (n int, err error) {
	n, _, err = conn.ReadFromAddrPort(b)
	return n, err
}

func (conn *quicStreamPacketConn) Write(b []byte) (n int, err error) {
	if !conn.targetAddrPort.IsValid() {
		return 0, errors.New("tuic: association has no valid target address")
	}
	return conn.WriteToAddrPort(b, conn.targetAddrPort)
}

var _ net.PacketConn = (*quicStreamPacketConn)(nil)
