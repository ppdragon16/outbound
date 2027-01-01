package netstack

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
)

const (
	udpHeaderLen  = 8
	udpRxQueueCap = 256
)

type udpPacket struct {
	src netip.AddrPort
	buf []byte
}

// UDPConn is a dual-stack pooled net.PacketConn bound to an ephemeral UDP port
// on the userspace Stack. It also implements the zero-alloc WriteToAddrPort and
// ReadFromAddrPort fast paths used by netproxy.BindPacketConn.
type UDPConn struct {
	stack *Stack
	port  uint16

	readDeadline  protocol.Deadline
	writeDeadline protocol.Deadline

	mu     sync.Mutex
	queue  []udpPacket
	head   int
	notify chan struct{}
	done   chan struct{}
	closed bool
}

// ListenUDP allocates a dual-stack wildcard UDP socket on s.
func (s *Stack) ListenUDP() (*UDPConn, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrClosed
	}
	port, err := s.allocEphemeralUDPLocked()
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	u := &UDPConn{
		stack:         s,
		port:          port,
		readDeadline:  protocol.MakeDeadline(),
		writeDeadline: protocol.MakeDeadline(),
		notify:        make(chan struct{}, 1),
		done:          make(chan struct{}),
	}
	s.udpSockets[port] = u
	s.mu.Unlock()
	return u, nil
}

func (s *Stack) handleUDPPacket(src, dst netip.Addr, payload []byte) {
	if len(payload) < udpHeaderLen {
		return
	}
	udpLen := int(binary.BigEndian.Uint16(payload[4:6]))
	if udpLen < udpHeaderLen || udpLen > len(payload) {
		return
	}
	payload = payload[:udpLen]
	csum := binary.BigEndian.Uint16(payload[6:8])
	if src.Is6() && csum == 0 {
		// RFC 8200 §8.1: UDP over IPv6 MUST NOT have a zero checksum.
		return
	}
	if csum != 0 {
		if transportChecksum(src, dst, ipProtoUDP, payload) != 0 {
			return
		}
	}
	srcPort := binary.BigEndian.Uint16(payload[0:2])
	dstPort := binary.BigEndian.Uint16(payload[2:4])
	data := payload[udpHeaderLen:]

	s.mu.RLock()
	u := s.udpSockets[dstPort]
	s.mu.RUnlock()
	if u == nil {
		return
	}
	u.deliver(netip.AddrPortFrom(src, srcPort), data)
}

func (u *UDPConn) deliver(src netip.AddrPort, data []byte) {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	qLen := len(u.queue) - u.head
	if qLen >= udpRxQueueCap {
		// Drop incoming datagram when queue is full.
		u.mu.Unlock()
		return
	}
	buf := pool.GetBuffer(len(data))
	copy(buf, data)
	if u.head > 0 && u.head == len(u.queue) {
		u.queue = u.queue[:0]
		u.head = 0
	} else if u.head > 32 && u.head >= len(u.queue)/2 {
		n := copy(u.queue, u.queue[u.head:])
		u.queue = u.queue[:n]
		u.head = 0
	}
	u.queue = append(u.queue, udpPacket{src: src, buf: buf})
	u.mu.Unlock()

	select {
	case u.notify <- struct{}{}:
	default:
	}
}

func (u *UDPConn) ReadFromAddrPort(p []byte) (int, netip.AddrPort, error) {
	for {
		u.mu.Lock()
		if u.head < len(u.queue) {
			pkt := u.queue[u.head]
			u.queue[u.head] = udpPacket{}
			u.head++
			if u.head >= len(u.queue) {
				u.queue = u.queue[:0]
				u.head = 0
			}
			u.mu.Unlock()
			n := copy(p, pkt.buf)
			pool.PutBuffer(pkt.buf)
			return n, pkt.src, nil
		}
		if u.closed {
			u.mu.Unlock()
			return 0, netip.AddrPort{}, net.ErrClosed
		}
		u.mu.Unlock()

		// Check read deadline before blocking.
		dl := u.readDeadline.Wait()
		select {
		case <-dl:
			return 0, netip.AddrPort{}, errTimeout{}
		case <-u.done:
			return 0, netip.AddrPort{}, net.ErrClosed
		case <-u.notify:
		}
	}
}

func (u *UDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, ap, err := u.ReadFromAddrPort(p)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

func (u *UDPConn) WriteToAddrPort(p []byte, dst netip.AddrPort) (int, error) {
	if !dst.IsValid() || dst.Port() == 0 {
		return 0, errors.New("netstack: invalid UDP destination")
	}
	dstIP := dst.Addr().Unmap()
	srcIP, err := u.stack.localFor(dstIP)
	if err != nil {
		return 0, err
	}
	u.mu.Lock()
	closed := u.closed
	u.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	select {
	case <-u.writeDeadline.Wait():
		return 0, errTimeout{}
	default:
	}

	ipHdrLen := ipHeaderLenFor(srcIP)
	udpLen := udpHeaderLen + len(p)
	totalLen := ipHdrLen + udpLen
	if totalLen > u.stack.mtu || udpLen > 65535 {
		return 0, ErrPacketTooLarge
	}

	buf := pool.GetBuffer(totalLen)
	defer pool.PutBuffer(buf)
	u.stack.buildIPHeader(buf, srcIP, dstIP, ipProtoUDP, udpLen, false)
	udp := buf[ipHdrLen:totalLen]
	binary.BigEndian.PutUint16(udp[0:2], u.port)
	binary.BigEndian.PutUint16(udp[2:4], dst.Port())
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	udp[6] = 0
	udp[7] = 0
	copy(udp[udpHeaderLen:], p)
	csum := transportChecksum(srcIP, dstIP, ipProtoUDP, udp)
	if csum == 0 {
		// RFC 768 / RFC 8200: transmitted zero checksum is encoded as 0xffff.
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], csum)
	if err := u.stack.sendPacket(buf[:totalLen]); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (u *UDPConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok || ua == nil {
		return 0, errors.New("netstack: WriteTo requires *net.UDPAddr")
	}
	return u.WriteToAddrPort(p, ua.AddrPort())
}

func (u *UDPConn) LocalAddr() net.Addr {
	ip := u.stack.localIPv4
	if !ip.IsValid() {
		ip = u.stack.localIPv6
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, u.port))
}

func (u *UDPConn) SetDeadline(t time.Time) error {
	u.readDeadline.Set(t)
	u.writeDeadline.Set(t)
	return nil
}

func (u *UDPConn) SetReadDeadline(t time.Time) error {
	u.readDeadline.Set(t)
	return nil
}

func (u *UDPConn) SetWriteDeadline(t time.Time) error {
	u.writeDeadline.Set(t)
	return nil
}

func (u *UDPConn) Close() error {
	u.stack.mu.Lock()
	if cur, ok := u.stack.udpSockets[u.port]; ok && cur == u {
		delete(u.stack.udpSockets, u.port)
	}
	u.stack.mu.Unlock()
	u.closeNoUnregister()
	return nil
}

func (u *UDPConn) closeNoUnregister() {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	u.closed = true
	for i := u.head; i < len(u.queue); i++ {
		if u.queue[i].buf != nil {
			pool.PutBuffer(u.queue[i].buf)
		}
		u.queue[i] = udpPacket{}
	}
	u.queue = nil
	u.head = 0
	u.mu.Unlock()

	u.readDeadline.Close()
	u.writeDeadline.Close()
	close(u.done)
}

type errTimeout struct{}

func (errTimeout) Error() string   { return "i/o timeout" }
func (errTimeout) Timeout() bool   { return true }
func (errTimeout) Temporary() bool { return true }
