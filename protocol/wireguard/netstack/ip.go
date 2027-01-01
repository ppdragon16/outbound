package netstack

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/daeuniverse/outbound/pool"
)

const (
	DefaultMTU = 1408
	MinIPv4MTU = 576
	MinIPv6MTU = 1280
	MaxMTU     = 65535

	ipProtoICMP   uint8 = 1
	ipProtoTCP    uint8 = 6
	ipProtoUDP    uint8 = 17
	ipProtoICMPv6 uint8 = 58

	ipv4HeaderLen = 20
	ipv6HeaderLen = 40
)

var (
	ErrClosed            = errors.New("netstack: closed")
	ErrUnsupportedFamily = errors.New("netstack: address family not configured on tunnel")
	ErrPacketTooLarge    = errors.New("netstack: packet exceeds MTU")
)

// StackConfig configures a lightweight userspace IPv4/IPv6 stack.
type StackConfig struct {
	LocalAddresses []netip.Prefix
	MTU            int
	SendPacket     func(pkt []byte) error
}

// Stack is a pooled, zero-dependency userspace IPv4/IPv6 + UDP + TCP stack
// designed to sit behind a WireGuard tunnel.
//
// Locking invariant: s.mu is NEVER held while calling into TCPConn, UDPConn,
// TCPListener, or s.sendPacket.
type Stack struct {
	localIPv4  netip.Addr
	localIPv6  netip.Addr
	mtu        int
	sendPacket func(pkt []byte) error
	ipID       atomic.Uint32

	mu           sync.RWMutex
	tcpConns     map[tcpFlowKey]*TCPConn
	tcpListeners map[uint16]*TCPListener
	udpSockets   map[uint16]*UDPConn
	nextPort     uint16
	closed       bool
}

// NewStack validates cfg and returns a ready-to-use Stack.
func NewStack(cfg StackConfig) (*Stack, error) {
	if cfg.SendPacket == nil {
		return nil, errors.New("netstack: SendPacket is required")
	}
	var v4, v6 netip.Addr
	for _, p := range cfg.LocalAddresses {
		if !p.IsValid() || !p.Addr().IsValid() {
			return nil, fmt.Errorf("netstack: invalid local prefix %q", p)
		}
		addr := p.Addr().Unmap()
		if addr.Is4() {
			if !v4.IsValid() {
				v4 = addr
			}
		} else {
			if !v6.IsValid() {
				v6 = addr
			}
		}
	}
	if !v4.IsValid() && !v6.IsValid() {
		return nil, errors.New("netstack: at least one local address is required")
	}
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = DefaultMTU
	}
	minMTU := MinIPv4MTU
	if v6.IsValid() {
		minMTU = MinIPv6MTU
	}
	if mtu < minMTU || mtu > MaxMTU {
		return nil, fmt.Errorf("netstack: invalid MTU %d (want %d..%d)", mtu, minMTU, MaxMTU)
	}

	var seed [2]byte
	_, _ = rand.Read(seed[:])
	initPort := uint16(49152) + (binary.BigEndian.Uint16(seed[:]) % (65535 - 49152 + 1))

	return &Stack{
		localIPv4:    v4,
		localIPv6:    v6,
		mtu:          mtu,
		sendPacket:   cfg.SendPacket,
		tcpConns:     make(map[tcpFlowKey]*TCPConn),
		tcpListeners: make(map[uint16]*TCPListener),
		udpSockets:   make(map[uint16]*UDPConn),
		nextPort:     initPort,
	}, nil
}

func (s *Stack) LocalIPv4() netip.Addr { return s.localIPv4 }
func (s *Stack) LocalIPv6() netip.Addr { return s.localIPv6 }
func (s *Stack) MTU() int              { return s.mtu }

func (s *Stack) localFor(dst netip.Addr) (netip.Addr, error) {
	dst = dst.Unmap()
	if dst.Is4() {
		if !s.localIPv4.IsValid() {
			return netip.Addr{}, ErrUnsupportedFamily
		}
		return s.localIPv4, nil
	}
	if dst.Is6() {
		if !s.localIPv6.IsValid() {
			return netip.Addr{}, ErrUnsupportedFamily
		}
		return s.localIPv6, nil
	}
	return netip.Addr{}, errors.New("netstack: invalid destination IP")
}

func (s *Stack) matchesLocal(dst netip.Addr) bool {
	if dst.Is4() {
		return s.localIPv4.IsValid() && dst == s.localIPv4
	}
	return s.localIPv6.IsValid() && dst == s.localIPv6
}

// allocEphemeralTCPLocked returns an unused ephemeral port for dst (caller holds s.mu).
func (s *Stack) allocEphemeralTCPLocked(local, remote netip.AddrPort) (uint16, error) {
	const base = 49152
	const span = 65535 - base + 1
	for range span {
		p := s.nextPort
		if p < base {
			p = base
		}
		s.nextPort = base + ((p - base + 1) % span)
		key := tcpFlowKey{localIP: local.Addr(), remoteIP: remote.Addr(), localPort: p, remotePort: remote.Port()}
		if _, exists := s.tcpConns[key]; !exists {
			if _, listened := s.tcpListeners[p]; !listened {
				return p, nil
			}
		}
	}
	return 0, errors.New("netstack: no ephemeral TCP port available")
}

// allocEphemeralTCPListenerLocked returns an unused TCP port not bound by any listener or conn (caller holds s.mu).
func (s *Stack) allocEphemeralTCPListenerLocked() (uint16, error) {
	const base = 49152
	const span = 65535 - base + 1
	for range span {
		p := s.nextPort
		if p < base {
			p = base
		}
		s.nextPort = base + ((p - base + 1) % span)
		if _, listened := s.tcpListeners[p]; listened {
			continue
		}
		inUse := false
		for k := range s.tcpConns {
			if k.localPort == p {
				inUse = true
				break
			}
		}
		if !inUse {
			return p, nil
		}
	}
	return 0, errors.New("netstack: no ephemeral TCP listener port available")
}

// allocEphemeralUDPLocked returns an unused ephemeral UDP port (caller holds s.mu).
func (s *Stack) allocEphemeralUDPLocked() (uint16, error) {
	const base = 49152
	const span = 65535 - base + 1
	for range span {
		p := s.nextPort
		if p < base {
			p = base
		}
		s.nextPort = base + ((p - base + 1) % span)
		if _, exists := s.udpSockets[p]; !exists {
			return p, nil
		}
	}
	return 0, errors.New("netstack: no ephemeral UDP port available")
}

// Close closes all active TCP connections, listeners, and UDP sockets.
func (s *Stack) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	conns := make([]*TCPConn, 0, len(s.tcpConns))
	for k, c := range s.tcpConns {
		conns = append(conns, c)
		delete(s.tcpConns, k)
	}
	listeners := make([]*TCPListener, 0, len(s.tcpListeners))
	for p, l := range s.tcpListeners {
		listeners = append(listeners, l)
		delete(s.tcpListeners, p)
	}
	udps := make([]*UDPConn, 0, len(s.udpSockets))
	for p, u := range s.udpSockets {
		udps = append(udps, u)
		delete(s.udpSockets, p)
	}
	s.mu.Unlock()

	for _, c := range conns {
		c.abort(ErrClosed)
	}
	for _, l := range listeners {
		l.closeNoUnregister()
	}
	for _, u := range udps {
		u.closeNoUnregister()
	}
	return nil
}

// checksumAdd adds b to the running RFC 1071 one's-complement sum.
func checksumAdd(sum uint32, b []byte) uint32 {
	i := 0
	for ; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if i < len(b) {
		sum += uint32(b[i]) << 8
	}
	return sum
}

// checksumFinish folds carries and inverts the RFC 1071 sum.
func checksumFinish(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func ipv4Checksum(hdr []byte) uint16 {
	return checksumFinish(checksumAdd(0, hdr))
}

func pseudoHeaderSum(src, dst netip.Addr, proto uint8, payloadLen int) uint32 {
	var sum uint32
	if src.Is4() {
		sb := src.As4()
		db := dst.As4()
		sum = checksumAdd(sum, sb[:])
		sum = checksumAdd(sum, db[:])
		sum += uint32(proto)
		sum += uint32(payloadLen)
	} else {
		sb := src.As16()
		db := dst.As16()
		sum = checksumAdd(sum, sb[:])
		sum = checksumAdd(sum, db[:])
		sum += uint32(payloadLen >> 16)
		sum += uint32(payloadLen & 0xffff)
		sum += uint32(proto)
	}
	return sum
}

func transportChecksum(src, dst netip.Addr, proto uint8, payload []byte) uint16 {
	sum := pseudoHeaderSum(src, dst, proto, len(payload))
	sum = checksumAdd(sum, payload)
	return checksumFinish(sum)
}

func ipHeaderLenFor(ip netip.Addr) int {
	if ip.Is4() {
		return ipv4HeaderLen
	}
	return ipv6HeaderLen
}

func (s *Stack) buildIPHeader(buf []byte, src, dst netip.Addr, proto uint8, payloadLen int, df bool) {
	if src.Is4() {
		buf[0] = 0x45 // version 4, IHL 5 (20 bytes)
		buf[1] = 0
		binary.BigEndian.PutUint16(buf[2:4], uint16(ipv4HeaderLen+payloadLen))
		id := uint16(s.ipID.Add(1))
		binary.BigEndian.PutUint16(buf[4:6], id)
		var flagsFrag uint16
		if df {
			flagsFrag = 0x4000 // Don't Fragment
		}
		binary.BigEndian.PutUint16(buf[6:8], flagsFrag)
		buf[8] = 64 // TTL
		buf[9] = proto
		buf[10] = 0
		buf[11] = 0
		sb := src.As4()
		db := dst.As4()
		copy(buf[12:16], sb[:])
		copy(buf[16:20], db[:])
		binary.BigEndian.PutUint16(buf[10:12], ipv4Checksum(buf[:20]))
		return
	}
	buf[0] = 0x60 // version 6
	buf[1] = 0
	buf[2] = 0
	buf[3] = 0
	binary.BigEndian.PutUint16(buf[4:6], uint16(payloadLen))
	buf[6] = proto
	buf[7] = 64 // Hop Limit
	sb := src.As16()
	db := dst.As16()
	copy(buf[8:24], sb[:])
	copy(buf[24:40], db[:])
}

// DeliverPacket parses an inbound IPv4/IPv6 packet and dispatches it.
// The caller retains ownership of pkt and may reuse it after DeliverPacket returns.
func (s *Stack) DeliverPacket(pkt []byte) {
	if len(pkt) < ipv4HeaderLen {
		return
	}
	version := pkt[0] >> 4
	var (
		src, dst netip.Addr
		proto    uint8
		payload  []byte
	)
	switch version {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < ipv4HeaderLen || ihl > len(pkt) {
			return
		}
		totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
		if totalLen < ihl || totalLen > len(pkt) {
			return
		}
		if ipv4Checksum(pkt[:ihl]) != 0 {
			return
		}
		// Drop IPv4 fragments (non-zero fragment offset or MF bit).
		flagsFrag := binary.BigEndian.Uint16(pkt[6:8])
		if flagsFrag&0x3fff != 0 {
			return
		}
		proto = pkt[9]
		src = netip.AddrFrom4([4]byte(pkt[12:16]))
		dst = netip.AddrFrom4([4]byte(pkt[16:20]))
		payload = pkt[ihl:totalLen]
	case 6:
		if len(pkt) < ipv6HeaderLen {
			return
		}
		payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
		if ipv6HeaderLen+payloadLen > len(pkt) {
			return
		}
		proto = pkt[6]
		src = netip.AddrFrom16([16]byte(pkt[8:24]))
		dst = netip.AddrFrom16([16]byte(pkt[24:40]))
		payload = pkt[ipv6HeaderLen : ipv6HeaderLen+payloadLen]
		// Skip minimal well-known IPv6 extension headers.
		for range 8 {
			switch proto {
			case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options
				if len(payload) < 2 {
					return
				}
				next := payload[0]
				extLen := (int(payload[1]) + 1) * 8
				if extLen > len(payload) {
					return
				}
				proto = next
				payload = payload[extLen:]
				continue
			case 44: // Fragment header: drop fragmented packets.
				return
			}
			break
		}
	default:
		return
	}

	if !s.matchesLocal(dst) {
		return
	}

	switch proto {
	case ipProtoTCP:
		s.handleTCPPacket(src, dst, payload)
	case ipProtoUDP:
		s.handleUDPPacket(src, dst, payload)
	case ipProtoICMP:
		s.handleICMPv4(src, dst, payload)
	case ipProtoICMPv6:
		s.handleICMPv6(src, dst, payload)
	}
}

func (s *Stack) handleICMPv4(src, dst netip.Addr, payload []byte) {
	if len(payload) < 8 {
		return
	}
	if checksumFinish(checksumAdd(0, payload)) != 0 {
		return
	}
	switch payload[0] {
	case 8: // Echo Request -> Echo Reply
		if payload[1] != 0 {
			return
		}
		totalLen := ipv4HeaderLen + len(payload)
		if totalLen > s.mtu {
			return
		}
		buf := pool.GetBuffer(totalLen)
		defer pool.PutBuffer(buf)
		s.buildIPHeader(buf, dst, src, ipProtoICMP, len(payload), false)
		reply := buf[ipv4HeaderLen:totalLen]
		copy(reply, payload)
		reply[0] = 0 // Echo Reply
		reply[2] = 0
		reply[3] = 0
		binary.BigEndian.PutUint16(reply[2:4], checksumFinish(checksumAdd(0, reply)))
		_ = s.sendPacket(buf[:totalLen])
	case 3: // Destination Unreachable
		code := payload[1]
		quoted := payload[8:]
		if len(quoted) < ipv4HeaderLen+4 || quoted[0]>>4 != 4 {
			return
		}
		ihl := int(quoted[0]&0x0f) * 4
		if ihl < ipv4HeaderLen || len(quoted) < ihl+4 {
			return
		}
		// Reject fragmented inner IPv4 packets (non-zero fragment offset).
		if binary.BigEndian.Uint16(quoted[6:8])&0x1fff != 0 {
			return
		}
		if code == 4 { // Fragmentation Needed (PMTUD)
			nextHopMTU := int(binary.BigEndian.Uint16(payload[6:8]))
			quotedSrc := netip.AddrFrom4([4]byte(quoted[12:16]))
			if quotedSrc == dst && nextHopMTU >= MinIPv4MTU && nextHopMTU < s.mtu {
				s.handlePacketTooBig(quoted[9], dst, netip.AddrFrom4([4]byte(quoted[16:20])), quoted[ihl:], nextHopMTU)
			}
			return
		}
		// Codes 0,1,2,3,9,10,13 -> fail matching SYN_SENT TCP flow quickly.
		switch code {
		case 0, 1, 2, 3, 9, 10, 13:
			if quoted[9] == ipProtoTCP && netip.AddrFrom4([4]byte(quoted[12:16])) == dst {
				l4 := quoted[ihl:]
				if len(l4) < 8 {
					return
				}
				lPort := binary.BigEndian.Uint16(l4[0:2])
				rPort := binary.BigEndian.Uint16(l4[2:4])
				rIP := netip.AddrFrom4([4]byte(quoted[16:20]))
				s.notifyTCPUnreachable(dst, rIP, lPort, rPort, l4, fmt.Errorf("netstack: ICMP unreachable (code %d)", code))
			}
		}
	}
}

func (s *Stack) handleICMPv6(src, dst netip.Addr, payload []byte) {
	if len(payload) < 8 {
		return
	}
	if transportChecksum(src, dst, ipProtoICMPv6, payload) != 0 {
		return
	}
	switch payload[0] {
	case 128: // Echo Request -> Echo Reply
		if payload[1] != 0 {
			return
		}
		totalLen := ipv6HeaderLen + len(payload)
		if totalLen > s.mtu {
			return
		}
		buf := pool.GetBuffer(totalLen)
		defer pool.PutBuffer(buf)
		s.buildIPHeader(buf, dst, src, ipProtoICMPv6, len(payload), false)
		reply := buf[ipv6HeaderLen:totalLen]
		copy(reply, payload)
		reply[0] = 129 // Echo Reply
		reply[2] = 0
		reply[3] = 0
		binary.BigEndian.PutUint16(reply[2:4], transportChecksum(dst, src, ipProtoICMPv6, reply))
		_ = s.sendPacket(buf[:totalLen])
	case 2: // Packet Too Big
		nextHopMTU := int(binary.BigEndian.Uint32(payload[4:8]))
		quoted := payload[8:]
		if len(quoted) < ipv6HeaderLen+4 || quoted[0]>>4 != 6 {
			return
		}
		if netip.AddrFrom16([16]byte(quoted[8:24])) == dst && nextHopMTU >= MinIPv6MTU && nextHopMTU < s.mtu {
			s.handlePacketTooBig(quoted[6], dst, netip.AddrFrom16([16]byte(quoted[24:40])), quoted[ipv6HeaderLen:], nextHopMTU)
		}
	case 1: // Destination Unreachable
		code := payload[1]
		quoted := payload[8:]
		if len(quoted) < ipv6HeaderLen+4 || quoted[0]>>4 != 6 {
			return
		}
		if quoted[6] == ipProtoTCP && netip.AddrFrom16([16]byte(quoted[8:24])) == dst {
			l4 := quoted[ipv6HeaderLen:]
			lPort := binary.BigEndian.Uint16(l4[0:2])
			rPort := binary.BigEndian.Uint16(l4[2:4])
			rIP := netip.AddrFrom16([16]byte(quoted[24:40]))
			s.notifyTCPUnreachable(dst, rIP, lPort, rPort, l4, fmt.Errorf("netstack: ICMPv6 unreachable (code %d)", code))
		}
	}
}

func (s *Stack) handlePacketTooBig(proto uint8, localIP, remoteIP netip.Addr, l4 []byte, nextHopMTU int) {
	if proto != ipProtoTCP || len(l4) < 8 {
		return
	}
	lPort := binary.BigEndian.Uint16(l4[0:2])
	rPort := binary.BigEndian.Uint16(l4[2:4])
	icmpSeq := binary.BigEndian.Uint32(l4[4:8])
	key := tcpFlowKey{localIP: localIP, remoteIP: remoteIP, localPort: lPort, remotePort: rPort}
	s.mu.RLock()
	c := s.tcpConns[key]
	s.mu.RUnlock()
	if c != nil {
		c.clampPathMTU(nextHopMTU, icmpSeq)
	}
}

func (s *Stack) notifyTCPUnreachable(localIP, remoteIP netip.Addr, lPort, rPort uint16, l4 []byte, err error) {
	var icmpSeq uint32
	hasSeq := len(l4) >= 8
	if hasSeq {
		icmpSeq = binary.BigEndian.Uint32(l4[4:8])
	}
	key := tcpFlowKey{localIP: localIP, remoteIP: remoteIP, localPort: lPort, remotePort: rPort}
	s.mu.RLock()
	c := s.tcpConns[key]
	s.mu.RUnlock()
	if c != nil {
		c.handleICMPUnreachable(icmpSeq, hasSeq, err)
	}
}

// IPv4PacketLength extracts the IPv4/IPv6 total packet length from a raw IP
// packet header so WireGuard transport padding can be stripped safely.
// Returns 0 if the header is invalid or shorter than the buffer cannot hold it.
func IPPacketLength(pkt []byte) int {
	if len(pkt) < 1 {
		return 0
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < ipv4HeaderLen {
			return 0
		}
		ihl := int(pkt[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(pkt[2:4]))
		if ihl < ipv4HeaderLen || total < ihl || total > len(pkt) {
			return 0
		}
		return total
	case 6:
		if len(pkt) < ipv6HeaderLen {
			return 0
		}
		total := ipv6HeaderLen + int(binary.BigEndian.Uint16(pkt[4:6]))
		if total > len(pkt) {
			return 0
		}
		return total
	default:
		return 0
	}
}
