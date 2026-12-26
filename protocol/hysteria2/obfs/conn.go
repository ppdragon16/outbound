/*
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Per-packet obfuscation wrapper for net.PacketConn, ported from
 * github.com/apernet/hysteria (extras/obfs/conn.go), AGPL-3.0.
 */

package obfs

import (
	"encoding/binary"
	"errors"
	"math"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/daeuniverse/quic-go"
	"golang.org/x/net/ipv4"
)

const udpBufferSize = 2048 // QUIC packets are at most 1500 bytes long, so 2k should be more than enough

// obfuscator wraps a per-packet cipher.
// Obfuscate / Deobfuscate return the number of bytes written to out, or 0 if
// out is too small or the packet is not valid.
// Overhead is the number of bytes Obfuscate adds to every packet.
type obfuscator interface {
	Obfuscate(in, out []byte) int
	Deobfuscate(in, out []byte) int
	Overhead() int
}

var (
	errObfuscate = errors.New("obfs: obfuscator rejected the packet")
	errGSOSize   = errors.New("obfs: unusable UDP GSO segment size")
	// errMalformedOOB rejects ancillary data the kernel's layout cannot
	// explain, rather than guessing how the payload was segmented.
	errMalformedOOB = errors.New("obfs: malformed ancillary data")
)

var (
	_ net.PacketConn            = (*obfsPacketConn)(nil)
	_ quic.OOBCapablePacketConn = (*obfsPacketConnOOB)(nil)
	// The OOB tier is only sound when quic-go honours a wrapped conn's own
	// ReadBatch and its OOBSendThrough marker. An older quic-go would grant
	// this conn its raw-fd path instead, reading and sending around the
	// obfuscation without any error. Referencing the marker turns that into a
	// compile error ("undefined: quic.OOBWrappingSupported") rather than
	// silently unobfuscated traffic.
	_ = quic.OOBWrappingSupported // requires ppdragon16/quic-go >= next.utls.18
)

type obfsPacketConn struct {
	Conn net.PacketConn
	Obfs obfuscator

	readBuf    []byte
	readMutex  sync.Mutex
	writeBuf   []byte
	writeMutex sync.Mutex
}

// udpLikePacketConn is the subset of *net.UDPConn methods that quic-go relies
// on for UDP-specific optimizations (DF/PMTU detection and recv/send buffer
// sizing). Anything that satisfies this interface — including a wrapper — will
// keep those optimizations when wrapped in obfs.
type udpLikePacketConn interface {
	net.PacketConn
	SyscallConn() (syscall.RawConn, error)
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
}

// obfsPacketConnUDP is a special case of obfsPacketConn that wraps a
// UDP-flavored PacketConn. We pass additional methods through to quic-go to
// enable UDP-specific optimizations.
type obfsPacketConnUDP struct {
	*obfsPacketConn
	UDPConn udpLikePacketConn
}

// wrapPacketConn enables per-packet obfuscation on a net.PacketConn.
// The obfuscation is transparent to the caller - the n bytes returned by
// ReadFrom and WriteTo are the number of original bytes, not after
// obfuscation/deobfuscation.
func wrapPacketConn(conn net.PacketConn, ob obfuscator) net.PacketConn {
	opc := &obfsPacketConn{
		Conn:     conn,
		Obfs:     ob,
		readBuf:  make([]byte, udpBufferSize),
		writeBuf: make([]byte, udpBufferSize),
	}
	udpConn, ok := conn.(udpLikePacketConn)
	if !ok {
		return opc
	}
	opcUDP := &obfsPacketConnUDP{
		obfsPacketConn: opc,
		UDPConn:        udpConn,
	}
	// Prefer the OOB tier: it lets quic-go batch reads (recvmmsg) and use UDP
	// GSO on obfuscated traffic. Only granted when the conn can be given a
	// batch reader and quic-go can address its peer; see batchReaderFor and
	// oobPeerIsAddressable for why each is required.
	if oobConn, ok := conn.(oobPacketConn); ok {
		if batch := batchReaderFor(oobConn); batch != nil && oobPeerIsAddressable(conn) {
			return &obfsPacketConnOOB{
				obfsPacketConnUDP: opcUDP,
				OOB:               oobConn,
				batch:             batch,
			}
		}
	}
	return opcUDP
}

// oobPacketConn is the subset of *net.UDPConn quic-go builds its OOB path on
// (quic.OOBCapablePacketConn): single datagrams with ancillary data.
type oobPacketConn interface {
	udpLikePacketConn
	ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error)
	WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error)
}

// batchConn is quic-go's batch reader interface, matched structurally: when a
// conn handed to quic-go has a ReadBatch method, quic-go reads through it.
type batchConn interface {
	ReadBatch(ms []ipv4.Message, flags int) (int, error)
}

// batchReaderFor picks the batch reader the OOB wrapper deobfuscates from.
// A conn that reads batches itself (UDP port hopping drains a queue shared by
// its sockets) keeps doing so; any other OOB conn is read through x/net, which
// needs a net.Conn. A conn that is neither cannot be given a batch reader and
// must not be offered to quic-go as OOB-capable at all: quic-go would then
// read the raw fd and skip deobfuscation.
func batchReaderFor(conn oobPacketConn) batchConn {
	if bc, ok := conn.(batchConn); ok {
		return bc
	}
	if pc, ok := conn.(interface {
		net.PacketConn
		net.Conn
	}); ok {
		return ipv4.NewPacketConn(pc)
	}
	return nil
}

// oobPeerIsAddressable reports whether quic-go's OOB path can send to the peer
// the conn reports. That path takes a *net.UDPAddr and nothing else: quic-go
// asserts the type on every send, from its send queue goroutine, so another
// address type would take the process down. A client dials the conn's peer
// address whenever it has one, so a conn reporting a different type (a host
// name the dialer resolves per send, a port-hopping range given as host names)
// must stay on the per-packet wrapper, which does not expose a peer and leaves
// the client its configured address.
func oobPeerIsAddressable(conn net.PacketConn) bool {
	peer, ok := conn.(interface{ RemoteAddr() net.Addr })
	if !ok {
		return false
	}
	addr := peer.RemoteAddr()
	_, isUDP := addr.(*net.UDPAddr)
	return addr == nil || isUDP
}

func (c *obfsPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	for {
		c.readMutex.Lock()
		n, addr, err = c.Conn.ReadFrom(c.readBuf)
		if n <= 0 {
			c.readMutex.Unlock()
			return n, addr, err
		}
		n = c.Obfs.Deobfuscate(c.readBuf[:n], p)
		c.readMutex.Unlock()
		if n > 0 || err != nil {
			return n, addr, err
		}
		// Invalid packet, try again
	}
}

// ReadFromAddrPort forwards the quic-go fork's allocation-free read fast path
// through the obfuscation layer; without this forward the type assertion on
// the wrapper would fail and quic-go would fall back to the ReadFrom path.
// The returned addr must be valid on success — quic-go treats an invalid one
// as "fast path unsupported" and re-reads the socket via ReadFrom, silently
// dropping the packet.
func (c *obfsPacketConn) ReadFromAddrPort(p []byte) (n int, addr netip.AddrPort, err error) {
	apc, ok := c.Conn.(interface {
		ReadFromAddrPort([]byte) (int, netip.AddrPort, error)
	})
	if !ok {
		// Inner conn has no fast path; degrade to ReadFrom and convert.
		// Fail fast on unconvertible addresses: returning n>0 with an
		// invalid AddrPort would make quic-go drop the packet and re-read
		// the socket via ReadFrom.
		nn, a, rerr := c.ReadFrom(p)
		if rerr != nil {
			return 0, netip.AddrPort{}, rerr
		}
		ua, ok := a.(*net.UDPAddr)
		if !ok {
			return 0, netip.AddrPort{}, errors.New("obfs: inner conn returned a non-UDPAddr address")
		}
		return nn, ua.AddrPort(), nil
	}
	for {
		c.readMutex.Lock()
		nn, ap, rerr := apc.ReadFromAddrPort(c.readBuf)
		if nn <= 0 {
			c.readMutex.Unlock()
			return nn, ap, rerr
		}
		n = c.Obfs.Deobfuscate(c.readBuf[:nn], p)
		c.readMutex.Unlock()
		if n > 0 || rerr != nil {
			return n, ap, rerr
		}
		// Invalid packet, try again
	}
}

func (c *obfsPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	c.writeMutex.Lock()
	wire, err := c.obfuscatePacket(p)
	if err != nil {
		c.writeMutex.Unlock()
		return 0, err
	}
	_, err = c.Conn.WriteTo(wire, addr)
	c.writeMutex.Unlock()
	if err == nil {
		n = len(p)
	}
	return n, err
}

// obfuscatePacket obfuscates p into the shared write buffer and returns the
// wire bytes, valid until the next write.
func (c *obfsPacketConn) obfuscatePacket(p []byte) ([]byte, error) {
	wire := c.writeBuffer(len(p) + c.Obfs.Overhead())
	if n := c.Obfs.Obfuscate(p, wire); n > 0 {
		return wire[:n], nil
	}
	return nil, errObfuscate
}

// writeBuffer returns a scratch slice of length n backed by the shared write
// buffer, growing it when needed.
func (c *obfsPacketConn) writeBuffer(n int) []byte {
	if cap(c.writeBuf) < n {
		c.writeBuf = make([]byte, n)
	}
	return c.writeBuf[:n]
}

// WriteToAddrPort forwards the AddrPort-flavored write through the obfuscation
// layer so wrapper-wrapped conns satisfy the full PacketConnAddrPort shape.
func (c *obfsPacketConn) WriteToAddrPort(p []byte, addr netip.AddrPort) (n int, err error) {
	if apc, ok := c.Conn.(interface {
		WriteToAddrPort([]byte, netip.AddrPort) (int, error)
	}); ok {
		c.writeMutex.Lock()
		wire, oerr := c.obfuscatePacket(p)
		if oerr != nil {
			c.writeMutex.Unlock()
			return 0, oerr
		}
		_, err = apc.WriteToAddrPort(wire, addr)
		c.writeMutex.Unlock()
		if err == nil {
			n = len(p)
		}
		return n, err
	}
	// Inner conn has no fast path; degrade to the net.Addr write.
	return c.WriteTo(p, net.UDPAddrFromAddrPort(addr))
}

// HopNow forwards the on-demand port hop to the wrapped conn, so a caller that
// only holds the obfuscated packet conn (the hysteria2 client keeps this one)
// can still re-roll the endpoint port. It reports whether the wrapped conn can
// hop at all: obfuscation is also used for single-port addresses, where there
// is nothing to hop.
func (c *obfsPacketConn) HopNow() bool {
	if hopper, ok := c.Conn.(interface{ HopNow() bool }); ok {
		return hopper.HopNow()
	}
	return false
}

func (c *obfsPacketConn) Close() error {
	return c.Conn.Close()
}

func (c *obfsPacketConn) LocalAddr() net.Addr {
	return c.Conn.LocalAddr()
}

func (c *obfsPacketConn) SetDeadline(t time.Time) error {
	return c.Conn.SetDeadline(t)
}

func (c *obfsPacketConn) SetReadDeadline(t time.Time) error {
	return c.Conn.SetReadDeadline(t)
}

func (c *obfsPacketConn) SetWriteDeadline(t time.Time) error {
	return c.Conn.SetWriteDeadline(t)
}

func (c *obfsPacketConn) SetReadBuffer(bytes int) error {
	if sc, ok := c.Conn.(interface{ SetReadBuffer(int) error }); ok {
		return sc.SetReadBuffer(bytes)
	}
	return nil
}

func (c *obfsPacketConn) SetWriteBuffer(bytes int) error {
	if sc, ok := c.Conn.(interface{ SetWriteBuffer(int) error }); ok {
		return sc.SetWriteBuffer(bytes)
	}
	return nil
}

// UDP-specific methods below

func (c *obfsPacketConnUDP) SyscallConn() (syscall.RawConn, error) {
	return c.UDPConn.SyscallConn()
}

// OOB path below: quic-go's batched reads and UDP GSO, with the obfuscation
// applied per datagram.

// obfsPacketConnOOB wraps an OOB-capable conn so that quic-go runs its OOB path
// (recvmmsg batches, UDP GSO, ECN) on obfuscated traffic.
//
// ReadBatch is what keeps this correct: quic-go grants the OOB path to any
// quic.OOBCapablePacketConn and reads batches either through the conn's own
// ReadBatch or on the raw fd behind SyscallConn. The latter never passes
// through this wrapper, so without ReadBatch every received datagram would
// skip deobfuscation. OOBSendThrough marks the conn for quic-go's send hook,
// which calls WriteMsgUDP instead of sending on the raw fd.
type obfsPacketConnOOB struct {
	*obfsPacketConnUDP
	OOB   oobPacketConn
	batch batchConn

	// Guarded by readMutex together with the read buffer.
	wireBufs  [][]byte // wire-sized receive buffers, one per batch slot
	plainBufs [][]byte // the caller's buffers swapped out for wireBufs

	// Guarded by writeMutex.
	writeOOB []byte // control messages of the write in flight
}

// OOBSendThrough marks this conn as owning its sends: quic-go must hand the
// datagram and its control messages to WriteMsgUDP instead of sendmsg on the
// raw fd, or the payload would reach the wire unobfuscated.
func (c *obfsPacketConnOOB) OOBSendThrough() {}

// RemoteAddr exposes the peer address of the wrapped conn: the real server
// behind a fake-address wrapper, or the active hop of a UDP port-hopping conn.
// quic-go's OOB path requires a *net.UDPAddr peer, and a conn whose peer is one
// is on this wrapper precisely so quic-go gets it. The other wrappers do not
// expose a peer and leave the configured address as quic-go's peer.
func (c *obfsPacketConnOOB) RemoteAddr() net.Addr {
	if conn, ok := c.Conn.(interface{ RemoteAddr() net.Addr }); ok {
		return conn.RemoteAddr()
	}
	return nil
}

// ReadBatch receives one batch and deobfuscates each datagram into the caller's
// buffers.
//
// Wire datagrams land in private buffers: quic-go sizes its packet buffers for
// QUIC packets and has no room for the obfuscator's overhead, so reading
// straight into them would truncate every packet the salt pushes past their
// end. Each datagram is then deobfuscated into the caller's buffer, which is
// handed back with N set to the plaintext length. A datagram too short for the
// overhead keeps its slot with N == 0, which quic-go drops unread; anything
// longer is passed on for the QUIC layer to authenticate.
func (c *obfsPacketConnOOB) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	c.readMutex.Lock()
	defer c.readMutex.Unlock()

	plainBufs := c.stageWireBuffers(ms)
	n, err := c.batch.ReadBatch(ms, flags)
	for i := range ms {
		if i < n && plainBufs[i] != nil {
			ms[i].N = c.Obfs.Deobfuscate(ms[i].Buffers[0][:ms[i].N], plainBufs[i])
		}
		if plainBufs[i] != nil {
			ms[i].Buffers[0] = plainBufs[i]
		}
	}
	return n, err
}

// stageWireBuffers points every message's buffer at a wire-sized scratch
// buffer and returns the buffers it replaced, in order. A message without a
// buffer is left alone and gets a nil entry.
func (c *obfsPacketConnOOB) stageWireBuffers(ms []ipv4.Message) [][]byte {
	if len(c.wireBufs) < len(ms) {
		wireBufs := make([][]byte, len(ms))
		copy(wireBufs, c.wireBufs)
		for i := len(c.wireBufs); i < len(wireBufs); i++ {
			wireBufs[i] = make([]byte, udpBufferSize)
		}
		c.wireBufs = wireBufs
		c.plainBufs = make([][]byte, len(ms))
	}
	plainBufs := c.plainBufs[:len(ms)]
	for i := range ms {
		if len(ms[i].Buffers) == 0 {
			plainBufs[i] = nil
			continue
		}
		plainBufs[i] = ms[i].Buffers[0]
		ms[i].Buffers[0] = c.wireBufs[i]
	}
	return plainBufs
}

// ReadMsgUDP completes quic.OOBCapablePacketConn. quic-go reads through
// ReadBatch, but any other caller of the OOB interface must see deobfuscated
// datagrams too.
func (c *obfsPacketConnOOB) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error) {
	for {
		c.readMutex.Lock()
		n, oobn, flags, addr, err = c.OOB.ReadMsgUDP(c.readBuf, oob)
		if n <= 0 {
			c.readMutex.Unlock()
			return 0, oobn, flags, addr, err
		}
		n = c.Obfs.Deobfuscate(c.readBuf[:n], b)
		c.readMutex.Unlock()
		if n > 0 || err != nil {
			return n, oobn, flags, addr, err
		}
		// Invalid datagram, try again
	}
}

// WriteMsgUDP obfuscates b and sends it with the caller's ancillary data.
//
// A UDP GSO request (a UDP_SEGMENT control message) carries several QUIC
// packets as segments of one size, so each segment is obfuscated separately —
// every packet gets its own salt — and the segment size grows by the
// obfuscator's overhead, which keeps the kernel's splitting aligned. The
// control message is rewritten in a private copy. n counts the bytes of b, not
// the wire bytes.
func (c *obfsPacketConnOOB) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error) {
	c.writeMutex.Lock()
	defer c.writeMutex.Unlock()

	var wire []byte
	segSize, segOffset, segmented, err := udpSegmentInfo(oob)
	if err != nil {
		return 0, 0, err
	}
	if segmented {
		// A zero size is rejected rather than treated as "no segmentation":
		// the kernel refuses it too, and dividing by it would panic.
		if segSize <= 0 || segSize > math.MaxUint16-c.Obfs.Overhead() {
			return 0, 0, errGSOSize
		}
		if wire, err = c.obfuscateSegments(b, segSize); err != nil {
			return 0, 0, err
		}
		c.writeOOB = append(c.writeOOB[:0], oob...)
		binary.NativeEndian.PutUint16(c.writeOOB[segOffset:segOffset+2], uint16(segSize+c.Obfs.Overhead()))
		oob = c.writeOOB
	} else if wire, err = c.obfuscatePacket(b); err != nil {
		return 0, 0, err
	}
	n, oobn, err = c.OOB.WriteMsgUDP(wire, oob, addr)
	if err != nil {
		return n, oobn, err
	}
	return len(b), oobn, nil
}

// obfuscateSegments obfuscates b as a GSO batch of segSize-sized segments into
// the shared write buffer, laid out as segments of segSize plus the overhead.
func (c *obfsPacketConnOOB) obfuscateSegments(b []byte, segSize int) ([]byte, error) {
	overhead := c.Obfs.Overhead()
	segments := (len(b) + segSize - 1) / segSize
	wire := c.writeBuffer(len(b) + segments*overhead)
	src, dst := 0, 0
	for src < len(b) {
		end := min(src+segSize, len(b))
		n := c.Obfs.Obfuscate(b[src:end], wire[dst:])
		if n != end-src+overhead {
			return nil, errObfuscate
		}
		src, dst = end, dst+n
	}
	return wire[:dst], nil
}

// withUDPSegmentSize returns a copy of oob whose UDP_SEGMENT control message
// carries size. The copy is owned by the conn and valid until the next write.
func (c *obfsPacketConnOOB) withUDPSegmentSize(oob []byte, size uint16) ([]byte, error) {
	c.writeOOB = append(c.writeOOB[:0], oob...)
	if err := setUDPSegmentSize(c.writeOOB, size); err != nil {
		return nil, err
	}
	return c.writeOOB, nil
}
