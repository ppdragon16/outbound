package udphop

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/pkg/logger"
	"github.com/daeuniverse/outbound/pkg/oops"
	"github.com/daeuniverse/outbound/pool"
	P "github.com/daeuniverse/outbound/protocol"
	"github.com/sirupsen/logrus"
)

const (
	// packetQueueSize only has to absorb scheduling jitter between the
	// recvLoop producer(s) and the QUIC transport reader — microseconds of
	// work per packet on both sides. 256 slots ≈ 2.5 ms of tolerance at
	// 100 kpps (Gbit line rate), well past any QUIC cwnd-sized burst, and
	// keeps the eager per-conn reservation at 24 KB instead of 96 KB.
	// Overflow is a non-blocking drop; QUIC recovers from loss on its own.
	packetQueueSize = 256
	udpBufferSize   = 2048 // QUIC packets are at most 1500 bytes long, so 2k should be more than enough

	// minHopInterval is the shortest periodic hop interval accepted. A zero
	// interval is not clamped to a default: it disables the periodic hop
	// entirely, leaving the on-demand HopNow as the only way to move ports.
	minHopInterval = 5 * time.Second
)

type udpHopPacketConn struct {
	HopInterval time.Duration

	// addr is the source of port range and IP. Random ports are picked
	// on demand via addr.PickRandomAddr() rather than pre-expanding into
	// a slice — that would be ~11 KiB for "60000-65530".
	addr *UDPHopAddr

	dialFunc dialFunc

	connMutex   sync.RWMutex
	prevConn    net.Conn
	currentConn net.Conn
	closed      bool

	readBufferSize  int
	writeBufferSize int

	// udpPacket travels by VALUE: a pointer channel would force one 64B heap
	// allocation per received packet (~680 allocs/s measured in production,
	// 34% of the process's total alloc_space), while a buffered channel send
	// memmoves the struct into the ring buffer with zero heap traffic.
	recvQueue    chan udpPacket
	recvWG       sync.WaitGroup
	readDeadline P.Deadline

	ctx    context.Context
	cancel context.CancelFunc
}

type udpPacket struct {
	Buf      []byte
	N        int
	Addr     net.Addr
	AddrPort netip.AddrPort
	Err      error
}

type dialFunc = func(addr net.Addr) (net.Conn, error)

// NewUDPHopPacketConn wraps a port range in a net.PacketConn. hopInterval is
// the periodic hop period; 0 disables the periodic hop (an explicit HopNow
// still moves the port), any other value must be at least minHopInterval.
func NewUDPHopPacketConn(addr *UDPHopAddr, hopInterval time.Duration, dialFunc dialFunc) (net.PacketConn, error) {
	if hopInterval != 0 && hopInterval < minHopInterval {
		return nil, errors.New("hop interval must be at least 5 seconds")
	}
	if addr.TotalPorts() == 0 {
		return nil, InvalidPortError{addr.PortStr}
	}

	curConn, err := dialFunc(addr.PickRandomAddr())
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	hConn := &udpHopPacketConn{
		HopInterval:  hopInterval,
		addr:         addr,
		dialFunc:     dialFunc,
		currentConn:  curConn,
		recvQueue:    make(chan udpPacket, packetQueueSize),
		readDeadline: P.MakeDeadline(),
		ctx:          ctx,
		cancel:       cancel,
	}
	hConn.recvWG.Add(1)
	go hConn.recvLoop(curConn)
	if hopInterval > 0 {
		go hConn.hopLoop()
	}
	return hConn, nil
}

func (u *udpHopPacketConn) recvLoop(conn net.Conn) {
	defer u.recvWG.Done()
	// The underlying socket is connected, so the remote is fixed for this
	// recvLoop's lifetime — resolve both addr forms once instead of per packet.
	remoteAddr := conn.RemoteAddr()
	var remoteAddrPort netip.AddrPort
	if ua, ok := remoteAddr.(*net.UDPAddr); ok {
		remoteAddrPort = ua.AddrPort()
	}
	for {
		buf := pool.GetBuffer(udpBufferSize)
		n, err := conn.Read(buf)
		if err != nil {
			pool.PutBuffer(buf)
			netErr, ok := errors.AsType[net.Error](err)
			if ok && netErr.Timeout() {
				// Transient timeout on the underlying conn: forward to the
				// reader (if still alive) and keep receiving rather than
				// permanently killing recvLoop for this socket.
				if u.ctx.Err() != nil {
					return
				}
				select {
				case u.recvQueue <- udpPacket{nil, 0, nil, netip.AddrPort{}, netErr}:
				case <-u.ctx.Done():
					return
				}
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				// Routine hop-close of a retired socket — the per-hop
				// release accounting.
				if logger.Logger.IsLevelEnabled(logrus.DebugLevel) {
					logger.Logger.WithField("local", conn.LocalAddr().String()).
						Debug("[udphop] recvLoop exited: conn closed")
				}
			} else if logger.Logger.IsLevelEnabled(logrus.WarnLevel) {
				logger.Logger.WithField("local", conn.LocalAddr().String()).
					WithField("err", err.Error()).
					Warn("[udphop] recvLoop exited on unexpected error")
			}
			return
		}
		if u.ctx.Err() != nil {
			pool.PutBuffer(buf)
			return
		}
		select {
		case u.recvQueue <- udpPacket{buf, n, remoteAddr, remoteAddrPort, nil}:
			// Packet successfully queued
		default:
			// Queue is full, drop the packet
			pool.PutBuffer(buf)
		}
	}
}

// HopNow migrates the packet conn to a new random destination port right now,
// keeping the previous socket open to receive stragglers. It is the on-demand
// form of the periodic hop: the hysteria2 client calls it when the dae side
// retries a probe whose port just failed, so that retry does not land on the
// same port. The QUIC connection above is untouched, so no handshake is lost.
//
// The bool reports whether the conn can hop at all, which is always true here;
// it exists so wrappers that may hide a non-hopping conn underneath (obfs) can
// answer the same question honestly.
func (u *udpHopPacketConn) HopNow() bool {
	u.hop()
	return true
}

func (u *udpHopPacketConn) hopLoop() {
	ticker := time.NewTicker(u.HopInterval)
	defer ticker.Stop()
	for {
		select {
		case <-u.ctx.Done():
			return
		case <-ticker.C:
			u.hop()
		}
	}
}

func (u *udpHopPacketConn) hop() {
	u.connMutex.Lock()
	defer u.connMutex.Unlock()
	// Close may have won the lock while this hop was waiting for it. A socket
	// installed after Close would never be released: Close has already closed
	// the current and previous ones, and the hop loop is gone. Bail out before
	// dialing so a closing conn cannot leak an fd and a recvLoop goroutine.
	if u.ctx.Err() != nil {
		return
	}
	newConn, err := u.dialFunc(u.addr.PickRandomAddr())
	if err != nil {
		// Could be temporary, just skip this hop
		return
	}
	// We need to keep receiving packets from the previous connection,
	// because otherwise there will be packet loss due to the time gap
	// between we hop to a new port and the server acknowledges this change.
	// So we do the following:
	// Close prevConn,
	// move currentConn to prevConn,
	// set newConn as currentConn,
	// start recvLoop on newConn.
	if u.prevConn != nil {
		prevLocal := u.prevConn.LocalAddr().String()
		if err := u.prevConn.Close(); err != nil {
			// fd release is the resource that must not leak here; a failed
			// close is the only silent way it could.
			if logger.Logger.IsLevelEnabled(logrus.WarnLevel) {
				logger.Logger.WithField("local", prevLocal).
					Warn("[udphop] failed to close prev conn")
			}
		}
	}
	u.prevConn = u.currentConn
	u.currentConn = newConn
	// Set buffer sizes if previously set
	if u.readBufferSize > 0 {
		_ = trySetReadBuffer(u.currentConn, u.readBufferSize)
	}
	if u.writeBufferSize > 0 {
		_ = trySetWriteBuffer(u.currentConn, u.writeBufferSize)
	}
	u.recvWG.Add(1)
	go u.recvLoop(newConn)
}

func (u *udpHopPacketConn) ReadFrom(b []byte) (n int, addr net.Addr, err error) {
	select {
	case <-u.ctx.Done():
		return 0, nil, net.ErrClosed
	case <-u.readDeadline.Wait():
		return 0, nil, os.ErrDeadlineExceeded
	default:
	}
	select {
	case <-u.ctx.Done():
		return 0, nil, net.ErrClosed
	case <-u.readDeadline.Wait():
		return 0, nil, os.ErrDeadlineExceeded
	case p := <-u.recvQueue:
		if p.Err != nil {
			return 0, nil, p.Err
		}
		// Currently we do not check whether the packet is from
		// the server or not due to performance reasons.
		n := copy(b, p.Buf[:p.N])
		pool.PutBuffer(p.Buf)
		return n, p.Addr, nil
	}
}

// ReadFromAddrPort is the allocation-free read path consumed by the quic-go
// fork's basicConn.ReadPacket (it type-asserts this exact signature before
// falling back to ReadFrom). A successful return must carry a valid AddrPort:
// quic-go treats an invalid one as "fast path unsupported" and re-reads the
// socket via ReadFrom, silently dropping the packet. This holds because the
// underlying socket is dialed as "udp" — direct dialers always yield a
// *net.UDPAddr RemoteAddr. (Chained dialers that return custom Addr types
// never reach this code as valid UDP anyway.)
func (u *udpHopPacketConn) ReadFromAddrPort(b []byte) (n int, addr netip.AddrPort, err error) {
	select {
	case <-u.ctx.Done():
		return 0, netip.AddrPort{}, net.ErrClosed
	case <-u.readDeadline.Wait():
		return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
	default:
	}
	select {
	case <-u.ctx.Done():
		return 0, netip.AddrPort{}, net.ErrClosed
	case <-u.readDeadline.Wait():
		return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
	case p := <-u.recvQueue:
		if p.Err != nil {
			return 0, netip.AddrPort{}, p.Err
		}
		n := copy(b, p.Buf[:p.N])
		pool.PutBuffer(p.Buf)
		return n, p.AddrPort, nil
	}
}

func (u *udpHopPacketConn) WriteTo(b []byte, _ net.Addr) (n int, err error) {
	u.connMutex.RLock()
	defer u.connMutex.RUnlock()
	// The ctx check belongs inside the read lock. Close cancels ctx and then
	// closes both sockets under the write lock, so a check made before taking
	// the lock leaves a window where Close completes in between and this write
	// lands on a closed socket — returning "use of closed network connection"
	// from the socket itself instead of the conn's own net.ErrClosed.
	if u.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	// Skip the remote check for now, always write to the connected server,
	// for the same reason as in ReadFrom.
	return u.currentConn.Write(b)
}

// WriteToAddrPort mirrors WriteTo: the underlying socket is connected, so the
// address is ignored and the packet goes to the connected peer. Together with
// ReadFromAddrPort it completes the AddrPort-flavored PacketConn shape
// (dae's PacketConnAddrPort; the quic-go fork may grow a write fast path).
func (u *udpHopPacketConn) WriteToAddrPort(b []byte, _ netip.AddrPort) (n int, err error) {
	return u.WriteTo(b, nil)
}

func (u *udpHopPacketConn) Close() error {
	u.cancel()
	u.readDeadline.Set(time.Time{})
	u.connMutex.Lock()
	var err error
	if !u.closed {
		u.closed = true
		// Close prevConn and currentConn so all recvLoop goroutines unblock.
		err = u.currentConn.Close()
		if u.prevConn != nil {
			err = oops.Join(err, u.prevConn.Close())
		}
	}
	u.connMutex.Unlock()

	// Wait for every recvLoop to exit before draining recvQueue so no
	// in-flight goroutine can enqueue a pooled buffer after the drain.
	u.recvWG.Wait()

	for {
		select {
		case p := <-u.recvQueue:
			if p.Buf != nil {
				pool.PutBuffer(p.Buf)
			}
		default:
			return err
		}
	}
}

func (u *udpHopPacketConn) LocalAddr() net.Addr {
	u.connMutex.RLock()
	defer u.connMutex.RUnlock()
	return u.currentConn.LocalAddr()
}

func (u *udpHopPacketConn) SetDeadline(t time.Time) error {
	_ = u.SetReadDeadline(t)
	return u.SetWriteDeadline(t)
}

func (u *udpHopPacketConn) SetReadDeadline(t time.Time) error {
	// Apply read deadlines at the queue boundary rather than on the underlying
	// socket so a deadline expiry unblocks ReadFrom without disturbing recvLoop.
	u.readDeadline.Set(t)
	return nil
}

func (u *udpHopPacketConn) SetWriteDeadline(t time.Time) error {
	u.connMutex.RLock()
	defer u.connMutex.RUnlock()
	if u.prevConn != nil {
		_ = u.prevConn.SetWriteDeadline(t)
	}
	return u.currentConn.SetWriteDeadline(t)
}

// UDP-specific methods below.
//
// The hop conn deliberately implements *only* the plain PacketConn shape
// (ReadFrom/ReadFromAddrPort, WriteTo/WriteToAddrPort, the buffer setters and
// the deadline setters). It must NOT satisfy quic-go's OOBCapablePacketConn:
// that interface switches quic-go onto a raw-fd fast path which captures one
// syscall.RawConn and marshals one destination address when the transport is
// created. A hop replaces the socket (and therefore the fd) every interval, so
// that path would keep reading from the retired socket, and it cannot express a
// custom destination like this conn's port range at all. The plain path
// resolves the *current* socket on every read and write. The cost is quic-go's
// GSO/ECN/DF batching for hop links; sing-box's HopConn makes the same trade.

func (u *udpHopPacketConn) SetReadBuffer(bytes int) error {
	u.connMutex.Lock()
	defer u.connMutex.Unlock()
	u.readBufferSize = bytes
	if u.prevConn != nil {
		_ = trySetReadBuffer(u.prevConn, bytes)
	}
	return trySetReadBuffer(u.currentConn, bytes)
}

func (u *udpHopPacketConn) SetWriteBuffer(bytes int) error {
	u.connMutex.Lock()
	defer u.connMutex.Unlock()
	u.writeBufferSize = bytes
	if u.prevConn != nil {
		_ = trySetWriteBuffer(u.prevConn, bytes)
	}
	return trySetWriteBuffer(u.currentConn, bytes)
}

func trySetReadBuffer(pc net.Conn, bytes int) error {
	sc, ok := pc.(interface {
		SetReadBuffer(bytes int) error
	})
	if ok {
		return sc.SetReadBuffer(bytes)
	}
	return nil
}

func trySetWriteBuffer(pc net.Conn, bytes int) error {
	sc, ok := pc.(interface {
		SetWriteBuffer(bytes int) error
	})
	if ok {
		return sc.SetWriteBuffer(bytes)
	}
	return nil
}
