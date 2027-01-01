package netstack

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
)

const (
	tcpSendBufMax = 2 << 20 // 2 MiB
	tcpRecvBufMax = 2 << 20 // 2 MiB
	tcpMaxOOO     = 64
	tcpMaxSynRcvd = 128

	tcpDelayedACKDelay   = 40 * time.Millisecond
	tcpPersistMinDelay   = 500 * time.Millisecond
	tcpPersistMaxDelay   = 30 * time.Second
	tcpKeepaliveIdle     = 15 * time.Second
	tcpKeepaliveInterval = 15 * time.Second
	tcpKeepaliveProbes   = 6
	tcpTimeWaitDelay     = 5 * time.Second
	tcpFinWait2Timeout   = 30 * time.Second
	tcpMaxRetransmits    = 12
)

var (
	ErrConnReset   = errors.New("netstack: connection reset by peer")
	ErrConnRefused = errors.New("netstack: connection refused")
)

type tcpState uint8

const (
	tcpClosed tcpState = iota
	tcpSynSent
	tcpSynRcvd
	tcpEstablished
	tcpFinWait1
	tcpFinWait2
	tcpCloseWait
	tcpClosing
	tcpLastAck
	tcpTimeWait
)

type tcpFlowKey struct {
	localIP    netip.Addr
	remoteIP   netip.Addr
	localPort  uint16
	remotePort uint16
}

type tcpSegOut struct {
	seq           uint32
	endSeq        uint32 // seq + len(rem()) + (1 if SYN) + (1 if FIN)
	off           int    // bytes already cumulatively ACKed from head of data
	flags         uint8
	data          []byte // original pooled buffer head; always pass u.data to pool.PutBuffer
	sentAt        time.Time
	retransmitted bool
	sacked        bool
	lost          bool
}

func (u *tcpSegOut) rem() []byte {
	if u.off >= len(u.data) {
		return nil
	}
	return u.data[u.off:]
}

type tcpOOOSeg struct {
	seq  uint32
	data []byte // pooled
}

type parsedTCPSeg struct {
	srcPort uint16
	dstPort uint16
	seq     uint32
	ack     uint32
	flags   uint8
	win     uint16
	opts    parsedTCPOptions
	data    []byte
}

func (s *Stack) handleTCPPacket(src, dst netip.Addr, payload []byte) {
	if len(payload) < tcpBaseHeaderLen {
		return
	}
	dataOff := int(payload[12]>>4) * 4
	if dataOff < tcpBaseHeaderLen || dataOff > len(payload) {
		return
	}
	if transportChecksum(src, dst, ipProtoTCP, payload) != 0 {
		return
	}
	seg := parsedTCPSeg{
		srcPort: binary.BigEndian.Uint16(payload[0:2]),
		dstPort: binary.BigEndian.Uint16(payload[2:4]),
		seq:     binary.BigEndian.Uint32(payload[4:8]),
		ack:     binary.BigEndian.Uint32(payload[8:12]),
		flags:   payload[13],
		win:     binary.BigEndian.Uint16(payload[14:16]),
		data:    payload[dataOff:],
	}
	if dataOff > tcpBaseHeaderLen {
		seg.opts = parseTCPOptions(payload[tcpBaseHeaderLen:dataOff])
	}

	key := tcpFlowKey{
		localIP:    dst,
		remoteIP:   src,
		localPort:  seg.dstPort,
		remotePort: seg.srcPort,
	}

	s.mu.RLock()
	c := s.tcpConns[key]
	l := s.tcpListeners[seg.dstPort]
	s.mu.RUnlock()

	if c != nil {
		c.handleSegment(seg)
		return
	}
	if l != nil && seg.flags&tcpFlagSYN != 0 && seg.flags&tcpFlagACK == 0 && seg.flags&tcpFlagRST == 0 {
		l.handleSYN(key, seg)
		return
	}
	// No matching socket: respond with RST unless the inbound packet was already a RST.
	if seg.flags&tcpFlagRST == 0 {
		s.sendStatelessRST(dst, src, seg)
	}
}

func (s *Stack) sendStatelessRST(localIP, remoteIP netip.Addr, seg parsedTCPSeg) {
	var seq, ack uint32
	flags := tcpFlagRST
	if seg.flags&tcpFlagACK != 0 {
		seq = seg.ack
	} else {
		seq = 0
		ack = seg.seq + uint32(len(seg.data))
		if seg.flags&tcpFlagSYN != 0 {
			ack++
		}
		if seg.flags&tcpFlagFIN != 0 {
			ack++
		}
		flags |= tcpFlagACK
	}
	pkt := s.buildTCPPacket(localIP, remoteIP, seg.dstPort, seg.srcPort, seq, ack, flags, 0, nil, nil)
	if pkt != nil {
		_ = s.sendPacket(pkt)
		pool.PutBuffer(pkt)
	}
}

func (s *Stack) buildTCPPacket(localIP, remoteIP netip.Addr, lPort, rPort uint16, seq, ack uint32, flags uint8, win uint16, opts []byte, data []byte) []byte {
	ipHdrLen := ipHeaderLenFor(localIP)
	tcpHdrLen := tcpBaseHeaderLen + len(opts)
	tcpLen := tcpHdrLen + len(data)
	totalLen := ipHdrLen + tcpLen
	if totalLen > s.mtu {
		return nil
	}
	buf := pool.GetBuffer(totalLen)
	s.buildIPHeader(buf, localIP, remoteIP, ipProtoTCP, tcpLen, true)
	tcp := buf[ipHdrLen:totalLen]
	binary.BigEndian.PutUint16(tcp[0:2], lPort)
	binary.BigEndian.PutUint16(tcp[2:4], rPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = uint8((tcpHdrLen / 4) << 4)
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], win)
	tcp[16] = 0
	tcp[17] = 0
	tcp[18] = 0
	tcp[19] = 0
	if len(opts) > 0 {
		copy(tcp[tcpBaseHeaderLen:], opts)
	}
	if len(data) > 0 {
		copy(tcp[tcpHdrLen:], data)
	}
	csum := transportChecksum(localIP, remoteIP, ipProtoTCP, tcp)
	binary.BigEndian.PutUint16(tcp[16:18], csum)
	return buf[:totalLen]
}

func randomISN() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

// TCPListener accepts incoming TCP connections on a Stack port (primarily for tests).
type TCPListener struct {
	stack   *Stack
	port    uint16
	mu      sync.Mutex
	closed  bool
	synRcvd atomic.Int32
	accept  chan *TCPConn
	done    chan struct{}
}

// ListenTCP opens a dual-stack TCP listener on port (0 chooses an ephemeral port).
func (s *Stack) ListenTCP(port uint16) (*TCPListener, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrClosed
	}
	if port == 0 {
		var err error
		port, err = s.allocEphemeralTCPListenerLocked()
		if err != nil {
			s.mu.Unlock()
			return nil, err
		}
	}
	if _, exists := s.tcpListeners[port]; exists {
		s.mu.Unlock()
		return nil, errors.New("netstack: TCP port already in use")
	}
	l := &TCPListener{
		stack:  s,
		port:   port,
		accept: make(chan *TCPConn, 64),
		done:   make(chan struct{}),
	}
	s.tcpListeners[port] = l
	s.mu.Unlock()
	return l, nil
}

func (l *TCPListener) Addr() net.Addr {
	ip := l.stack.localIPv4
	if !ip.IsValid() {
		ip = l.stack.localIPv6
	}
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, l.port))
}

func (l *TCPListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.accept:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *TCPListener) Close() error {
	l.stack.mu.Lock()
	if cur, ok := l.stack.tcpListeners[l.port]; ok && cur == l {
		delete(l.stack.tcpListeners, l.port)
	}
	l.stack.mu.Unlock()
	l.closeNoUnregister()
	return nil
}

func (l *TCPListener) closeNoUnregister() {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	l.closed = true
	close(l.done)
	l.mu.Unlock()
	for {
		select {
		case c := <-l.accept:
			_ = c.Close()
		default:
			return
		}
	}
}

func (l *TCPListener) handleSYN(key tcpFlowKey, seg parsedTCPSeg) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	l.mu.Unlock()

	if l.synRcvd.Add(1) > tcpMaxSynRcvd {
		l.synRcvd.Add(-1)
		return
	}

	c := newTCPConn(l.stack, key, tcpSynRcvd)
	c.mu.Lock()
	c.iss = randomISN()
	c.sndUna = c.iss
	c.sndNxt = c.iss
	c.irs = seg.seq
	c.rcvNxt = seg.seq + 1
	c.rcvAdv = c.rcvNxt + uint32(tcpRecvBufMax)
	c.peerMSS = defaultMSSFor(l.stack.mtu, key.remoteIP.Is4())
	if seg.opts.hasMSS && int(seg.opts.mss) >= 68 && int(seg.opts.mss) < c.peerMSS {
		c.peerMSS = int(seg.opts.mss)
	}
	if seg.opts.hasWinScale {
		c.winScaleOK = true
		c.sndWinScale = seg.opts.winScale
		c.rcvWinScale = tcpWinScaleShift
	}
	c.sackOK = seg.opts.sackPerm
	if seg.opts.hasTimestamp {
		c.tsOK = true
		c.tsRecent = seg.opts.tsVal
	}
	c.updateEffMSSLocked()
	c.cc = newCubicCC(c.effMSS)
	c.sndWnd = uint32(seg.win) // Window Scale never applies to SYN/SYN-ACK itself.
	c.lastPeerWin = seg.win
	now := time.Now()
	c.lastRecv = now
	c.listener = l
	c.synCounted = true

	// Send SYN-ACK and arm retransmit/timeout timer so half-open conns never leak.
	pkt := c.buildSYNLocked(tcpFlagSYN | tcpFlagACK)
	c.rearmTimerLocked(now)
	c.mu.Unlock()

	l.stack.mu.Lock()
	if l.stack.closed {
		l.stack.mu.Unlock()
		if pkt != nil {
			pool.PutBuffer(pkt)
		}
		c.abort(ErrClosed)
		return
	}
	if _, exists := l.stack.tcpConns[key]; exists {
		l.stack.mu.Unlock()
		if pkt != nil {
			pool.PutBuffer(pkt)
		}
		c.abort(ErrClosed)
		return
	}
	l.stack.tcpConns[key] = c
	l.stack.mu.Unlock()

	if pkt != nil {
		_ = l.stack.sendPacket(pkt)
		pool.PutBuffer(pkt)
	}
}

// TCPConn implements net.Conn and netproxy.CloseWriter over the userspace Stack.
type TCPConn struct {
	stack *Stack
	key   tcpFlowKey

	readDeadline  protocol.Deadline
	writeDeadline protocol.Deadline

	mu           sync.Mutex
	state        tcpState
	listener     *TCPListener
	synCounted   bool
	acceptedSent bool

	err               error
	estCh             chan struct{}
	estClosed         bool
	done              chan struct{}
	readClosedCh      chan struct{}
	readClosedChDone  bool
	writeClosedCh     chan struct{}
	writeClosedChDone bool
	readNotify        chan struct{}
	wNotify           chan struct{}

	// Sequence & window state.
	iss         uint32
	sndUna      uint32
	sndNxt      uint32
	sndWnd      uint32
	lastPeerWin uint16
	sndWL1      uint32
	sndWL2      uint32
	winScaleOK  bool
	sndWinScale uint8
	rcvWinScale uint8
	sackOK      bool
	tsOK          bool
	tsRecent      uint32
	lastAckSent   uint32

	irs           uint32
	rcvNxt        uint32
	rcvAdv        uint32
	localMSS      int
	peerMSS       int
	effMSS        int
	pathMTU       int
	finReceived   bool
	finSeq        uint32
	finQueued     bool
	finSent       bool
	readClosed    bool
	writeClosed   bool
	localClosed   bool
	peerClosed    bool
	unregistered  bool
	lastAckedWin  uint32
	pendingACK    bool
	delACKDue     time.Time
	fullSegsSince int

	// Buffers & queues.
	sendBuf pool.PooledBuffer
	unacked []tcpSegOut
	recvBuf pool.PooledBuffer
	ooo     []tcpOOOSeg
	sacks   [tcpMaxSACKBlocks]sackBlock // most recent first
	numSACK int

	// Congestion & retransmission.
	cc          cubicCC
	rto         rtoEstimator
	dupACKs     int
	inRecovery  bool
	recoverSeq  uint32
	retransmits int

	// Persist & keepalive.
	persistActive  bool
	persistBackoff time.Duration
	persistDue     time.Time
	persistProbes  int
	lastRecv       time.Time
	kaProbes       int

	// Single timer driving RTO, delayed ACK, persist, keepalive, FIN_WAIT_2, and TIME_WAIT.
	timer        *time.Timer
	timerDue     time.Time
	timerStopped bool
	rtoDue       time.Time
	finWait2Due  time.Time
	timeWaitDue  time.Time
}

func newTCPConn(s *Stack, key tcpFlowKey, initialState tcpState) *TCPConn {
	baseMSS := defaultMSSFor(s.mtu, key.remoteIP.Is4())
	c := &TCPConn{
		stack:         s,
		key:           key,
		state:         initialState,
		readDeadline:  protocol.MakeDeadline(),
		writeDeadline: protocol.MakeDeadline(),
		estCh:         make(chan struct{}),
		done:          make(chan struct{}),
		readClosedCh:  make(chan struct{}),
		writeClosedCh: make(chan struct{}),
		readNotify:    make(chan struct{}, 1),
		wNotify:       make(chan struct{}, 1),
		localMSS:      baseMSS,
		peerMSS:       baseMSS,
		effMSS:        baseMSS,
		pathMTU:       s.mtu,
		cc:            newCubicCC(baseMSS),
		rto:           newRTOEstimator(),
		lastRecv:      time.Now(),
	}
	return c
}

// DialTCP opens an active TCP connection to dst, honoring ctx cancellation.
func (s *Stack) DialTCP(ctx context.Context, dst netip.AddrPort) (*TCPConn, error) {
	if !dst.IsValid() || dst.Port() == 0 {
		return nil, errors.New("netstack: invalid TCP destination")
	}
	dstIP := dst.Addr().Unmap()
	srcIP, err := s.localFor(dstIP)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrClosed
	}
	lPort, err := s.allocEphemeralTCPLocked(netip.AddrPortFrom(srcIP, 0), netip.AddrPortFrom(dstIP, dst.Port()))
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	key := tcpFlowKey{localIP: srcIP, remoteIP: dstIP, localPort: lPort, remotePort: dst.Port()}
	c := newTCPConn(s, key, tcpSynSent)
	c.mu.Lock()
	c.iss = randomISN()
	c.sndUna = c.iss
	c.sndNxt = c.iss
	c.rcvNxt = 0
	pkt := c.buildSYNLocked(tcpFlagSYN)
	c.rearmTimerLocked(time.Now())
	c.mu.Unlock()
	s.tcpConns[key] = c
	s.mu.Unlock()

	if pkt != nil {
		_ = s.sendPacket(pkt)
		pool.PutBuffer(pkt)
	}

	select {
	case <-c.estCh:
		c.mu.Lock()
		err := c.err
		state := c.state
		c.mu.Unlock()
		if state == tcpClosed && err != nil {
			return nil, err
		}
		if err != nil && state != tcpEstablished && state != tcpCloseWait {
			return nil, err
		}
		return c, nil
	case <-ctx.Done():
		c.abort(ctx.Err())
		return nil, ctx.Err()
	}
}

func (c *TCPConn) updateEffMSSLocked() {
	mss := min(c.localMSS, c.peerMSS)
	pmtuMSS := c.pathMTU - ipHeaderLenFor(c.key.localIP) - tcpBaseHeaderLen
	if pmtuMSS < mss {
		mss = pmtuMSS
	}
	if c.tsOK {
		mss -= tcpTimestampOptLen
	}
	if mss < 256 {
		if c.peerMSS >= 256 {
			mss = min(256, c.peerMSS)
		} else {
			mss = max(c.peerMSS, 68)
		}
	}
	c.effMSS = mss
}

func (c *TCPConn) advertiseWindowLocked() uint16 {
	avail := tcpRecvBufMax - c.recvBuf.Len()
	if avail < 0 {
		avail = 0
	}
	// Silly Window Syndrome avoidance: advertise 0 when below min(effMSS, buf/2) unless empty.
	if c.state == tcpEstablished || c.state == tcpCloseWait || c.state == tcpFinWait1 || c.state == tcpFinWait2 {
		if avail < min(c.effMSS, tcpRecvBufMax/2) {
			avail = 0
		}
	}
	var w uint32
	if c.winScaleOK && c.state != tcpSynSent && c.state != tcpSynRcvd {
		w = uint32(avail) >> c.rcvWinScale
	} else {
		w = uint32(avail)
	}
	if w > 0xffff {
		w = 0xffff
	}
	c.rcvAdv = c.rcvNxt + uint32(avail)
	if c.winScaleOK && c.state != tcpSynSent && c.state != tcpSynRcvd {
		c.lastAckedWin = w << c.rcvWinScale
	} else {
		c.lastAckedWin = w
	}
	return uint16(w)
}

func (c *TCPConn) buildSYNLocked(flags uint8) []byte {
	var opts [24]byte
	var n int
	if flags&tcpFlagACK != 0 {
		n = encodeSYNACKOptions(opts[:], uint16(c.localMSS), tcpWinScaleShift, c.winScaleOK, c.sackOK, c.tsOK, tcpNowTS(), c.tsRecent)
	} else {
		n = encodeSYNOptions(opts[:], uint16(c.localMSS), tcpWinScaleShift, tcpNowTS())
	}
	win := uint16(min(tcpRecvBufMax, 0xffff))
	seq := c.iss
	var ack uint32
	if flags&tcpFlagACK != 0 {
		ack = c.rcvNxt
		c.lastAckSent = ack
	}
	pkt := c.stack.buildTCPPacket(c.key.localIP, c.key.remoteIP, c.key.localPort, c.key.remotePort, seq, ack, flags, win, opts[:n], nil)
	now := time.Now()
	c.sndNxt = c.iss + 1
	c.unacked = append(c.unacked, tcpSegOut{
		seq:    seq,
		endSeq: seq + 1,
		flags:  flags,
		sentAt: now,
	})
	if c.rtoDue.IsZero() {
		c.rtoDue = now.Add(c.rto.current())
	}
	return pkt
}

func (c *TCPConn) buildDataOrCtrlLocked(seq, ack uint32, flags uint8, data []byte) []byte {
	var opts [40]byte
	optLen := 0
	sacks := c.sacks[:c.numSACK]
	if !c.sackOK {
		sacks = nil
	} else if len(data) > 0 {
		// Include SACK blocks only when they fit inside the path MTU alongside
		// data; if data is already at effMSS, leave SACK blocks for pure ACKs.
		baseOpt := 0
		if c.tsOK {
			baseOpt = tcpTimestampOptLen
		}
		avail := c.pathMTU - ipHeaderLenFor(c.key.localIP) - tcpBaseHeaderLen - baseOpt - len(data)
		maxBlocks := (avail - 4) / 8
		if maxBlocks <= 0 {
			sacks = nil
		} else if len(sacks) > maxBlocks {
			sacks = sacks[:maxBlocks]
		}
	}
	if c.tsOK || len(sacks) > 0 {
		optLen = encodeEstOptions(opts[:], c.tsOK, tcpNowTS(), c.tsRecent, sacks)
	}
	win := c.advertiseWindowLocked()
	if flags&tcpFlagACK != 0 {
		c.lastAckSent = ack
	}
	c.pendingACK = false
	c.delACKDue = time.Time{}
	c.fullSegsSince = 0
	return c.stack.buildTCPPacket(c.key.localIP, c.key.remoteIP, c.key.localPort, c.key.remotePort, seq, ack, flags, win, opts[:optLen], data)
}

// retransmitHeadLocked retransmits c.unacked[0], splitting it in-place if a
// subsequent PMTUD clamp reduced c.effMSS below len(seg.data).
func (c *TCPConn) retransmitHeadLocked(now time.Time) []byte {
	if len(c.unacked) == 0 {
		return nil
	}
	u := &c.unacked[0]
	u.sentAt = now
	u.retransmitted = true
	if u.flags&tcpFlagSYN != 0 {
		var opts [24]byte
		var n int
		win := uint16(min(tcpRecvBufMax, 0xffff))
		var ack uint32
		if u.flags&tcpFlagACK != 0 {
			ack = c.rcvNxt
			c.lastAckSent = ack
			n = encodeSYNACKOptions(opts[:], uint16(c.localMSS), tcpWinScaleShift, c.winScaleOK, c.sackOK, c.tsOK, tcpNowTS(), c.tsRecent)
		} else {
			n = encodeSYNOptions(opts[:], uint16(c.localMSS), tcpWinScaleShift, tcpNowTS())
		}
		return c.stack.buildTCPPacket(c.key.localIP, c.key.remoteIP, c.key.localPort, c.key.remotePort, u.seq, ack, u.flags, win, opts[:n], nil)
	}
	rem := u.rem()
	if len(rem) > c.effMSS {
		headEnd := u.seq + uint32(c.effMSS)
		tailData := pool.GetBuffer(len(rem) - c.effMSS)
		copy(tailData, rem[c.effMSS:])
		origFlags := u.flags
		origEnd := u.endSeq
		origLost := u.lost
		// Preserve u.data head for pool.PutBuffer; shrink visible endSeq and buffer cap slice.
		u.data = u.data[:u.off+c.effMSS]
		u.endSeq = headEnd
		u.flags = tcpFlagACK
		tail := tcpSegOut{
			seq:    headEnd,
			endSeq: origEnd,
			flags:  origFlags,
			data:   tailData,
			sentAt: now,
			lost:   origLost,
		}
		c.unacked = append(c.unacked, tcpSegOut{})
		copy(c.unacked[2:], c.unacked[1:])
		c.unacked[1] = tail
		u = &c.unacked[0]
		rem = u.rem()
	}
	return c.buildDataOrCtrlLocked(u.seq, c.rcvNxt, u.flags, rem)
}

func (c *TCPConn) sendPackets(pkts [][]byte) {
	for _, pkt := range pkts {
		if pkt == nil {
			continue
		}
		_ = c.stack.sendPacket(pkt)
		pool.PutBuffer(pkt)
	}
}

func (c *TCPConn) notifyEstablishedLocked() {
	if !c.estClosed {
		c.estClosed = true
		close(c.estCh)
	}
}

func (c *TCPConn) closeReadChLocked() {
	if !c.readClosedChDone {
		c.readClosedChDone = true
		close(c.readClosedCh)
	}
}

func (c *TCPConn) closeWriteChLocked() {
	if !c.writeClosedChDone {
		c.writeClosedChDone = true
		close(c.writeClosedCh)
	}
}

func (c *TCPConn) wakeRead() {
	select {
	case c.readNotify <- struct{}{}:
	default:
	}
}

func (c *TCPConn) wakeWrite() {
	select {
	case c.wNotify <- struct{}{}:
	default:
	}
}

func (c *TCPConn) unregister() {
	c.mu.Lock()
	if c.unregistered {
		c.mu.Unlock()
		return
	}
	c.unregistered = true
	c.mu.Unlock()

	c.stack.mu.Lock()
	if cur, ok := c.stack.tcpConns[c.key]; ok && cur == c {
		delete(c.stack.tcpConns, c.key)
	}
	c.stack.mu.Unlock()
}

func (c *TCPConn) freeUnackedLocked() {
	for i := range c.unacked {
		if c.unacked[i].data != nil {
			pool.PutBuffer(c.unacked[i].data)
			c.unacked[i].data = nil
		}
	}
	c.unacked = nil
}

func (c *TCPConn) freeOOOLocked() {
	for i := range c.ooo {
		if c.ooo[i].data != nil {
			pool.PutBuffer(c.ooo[i].data)
			c.ooo[i].data = nil
		}
	}
	c.ooo = nil
	c.numSACK = 0
}

func (c *TCPConn) releaseSynCountLocked() {
	if c.synCounted && c.listener != nil {
		c.synCounted = false
		c.listener.synRcvd.Add(-1)
	}
}

func (c *TCPConn) closeLocked(err error) {
	if c.state == tcpClosed {
		return
	}
	c.state = tcpClosed
	c.releaseSynCountLocked()
	if c.err == nil && err != nil {
		c.err = err
	}
	c.timerStopped = true
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	c.timerDue = time.Time{}
	c.rtoDue = time.Time{}
	c.finWait2Due = time.Time{}
	c.freeUnackedLocked()
	c.freeOOOLocked()
	c.sendBuf.Reset()
	if c.localClosed || c.readClosed || (c.peerClosed && c.recvBuf.Len() == 0) || (err != nil && err != io.EOF) {
		c.recvBuf.Reset()
	}
	c.notifyEstablishedLocked()
	c.closeReadChLocked()
	c.closeWriteChLocked()
	close(c.done)
}

func (c *TCPConn) abort(err error) {
	var rst []byte
	c.mu.Lock()
	if c.state != tcpClosed && c.state != tcpTimeWait {
		if c.state != tcpSynSent {
			rst = c.stack.buildTCPPacket(c.key.localIP, c.key.remoteIP, c.key.localPort, c.key.remotePort, c.sndNxt, c.rcvNxt, tcpFlagRST|tcpFlagACK, 0, nil, nil)
		}
	}
	c.closeLocked(err)
	c.mu.Unlock()

	if rst != nil {
		_ = c.stack.sendPacket(rst)
		pool.PutBuffer(rst)
	}
	c.readDeadline.Close()
	c.writeDeadline.Close()
	c.unregister()
}

func (c *TCPConn) clampPathMTU(nextHopMTU int, icmpSeq uint32) {
	c.mu.Lock()
	if c.state != tcpClosed && seqAfterEq(icmpSeq, c.sndUna) && seqBeforeEq(icmpSeq, c.sndNxt) && nextHopMTU < c.pathMTU {
		c.pathMTU = nextHopMTU
		c.updateEffMSSLocked()
		c.cc.setMSS(c.effMSS)
	}
	c.mu.Unlock()
}

func (c *TCPConn) handleICMPUnreachable(icmpSeq uint32, hasSeq bool, err error) {
	c.mu.Lock()
	if c.state != tcpSynSent {
		c.mu.Unlock()
		return
	}
	if hasSeq && (!seqAfterEq(icmpSeq, c.sndUna) || !seqBeforeEq(icmpSeq, c.sndNxt)) {
		c.mu.Unlock()
		return
	}
	c.closeLocked(err)
	c.mu.Unlock()
	c.readDeadline.Close()
	c.writeDeadline.Close()
	c.unregister()
}

func (c *TCPConn) rearmTimerLocked(now time.Time) {
	if c.timerStopped || c.state == tcpClosed {
		if c.timer != nil {
			c.timer.Stop()
			c.timer = nil
		}
		c.timerDue = time.Time{}
		return
	}
	var earliest time.Time
	pick := func(t time.Time) {
		if t.IsZero() {
			return
		}
		if earliest.IsZero() || t.Before(earliest) {
			earliest = t
		}
	}

	if c.state == tcpTimeWait {
		pick(c.timeWaitDue)
	} else {
		if len(c.unacked) > 0 && !c.rtoDue.IsZero() {
			pick(c.rtoDue)
		}
		if c.state == tcpFinWait2 {
			pick(c.finWait2Due)
		}
		if c.persistActive {
			pick(c.persistDue)
		}
		if c.pendingACK {
			pick(c.delACKDue)
		}
		if (c.state == tcpEstablished || c.state == tcpCloseWait) && len(c.unacked) == 0 {
			var ka time.Time
			if c.kaProbes == 0 {
				ka = c.lastRecv.Add(tcpKeepaliveIdle)
			} else {
				ka = c.lastRecv.Add(tcpKeepaliveIdle + time.Duration(c.kaProbes)*tcpKeepaliveInterval)
			}
			pick(ka)
		}
	}

	if earliest.IsZero() {
		if c.timer != nil {
			c.timer.Stop()
		}
		c.timerDue = time.Time{}
		return
	}
	delay := earliest.Sub(now)
	if delay < time.Millisecond {
		delay = time.Millisecond
	}
	c.timerDue = earliest
	if c.timer == nil {
		c.timer = time.AfterFunc(delay, c.onTimer)
	} else {
		c.timer.Reset(delay)
	}
}

func (c *TCPConn) onTimer() {
	var out [][]byte
	shouldUnreg := false
	now := time.Now()

	c.mu.Lock()
	if c.timerStopped || c.state == tcpClosed {
		c.mu.Unlock()
		return
	}
	if c.state == tcpTimeWait {
		if !now.Before(c.timeWaitDue) {
			c.closeLocked(io.EOF)
			shouldUnreg = true
			c.mu.Unlock()
			c.readDeadline.Close()
			c.writeDeadline.Close()
			c.unregister()
			return
		}
		c.rearmTimerLocked(now)
		c.mu.Unlock()
		return
	}

	if c.state == tcpFinWait2 && !c.finWait2Due.IsZero() && !now.Before(c.finWait2Due) {
		c.closeLocked(io.EOF)
		c.mu.Unlock()
		c.readDeadline.Close()
		c.writeDeadline.Close()
		c.unregister()
		return
	}

	// 1. Retransmission Timeout (RTO).
	if len(c.unacked) > 0 && !c.rtoDue.IsZero() && !now.Before(c.rtoDue) {
		c.retransmits++
		if c.retransmits > tcpMaxRetransmits {
			c.closeLocked(errors.New("netstack: TCP retransmit timeout"))
			c.mu.Unlock()
			c.readDeadline.Close()
			c.writeDeadline.Close()
			c.unregister()
			return
		}
		c.rto.bumpBackoff()
		c.rtoDue = now.Add(c.rto.current())
		c.cc.onTimeout()
		c.inRecovery = false
		c.dupACKs = 0
		for i := range c.unacked {
			c.unacked[i].sacked = false
			c.unacked[i].lost = true
		}
		if pkt := c.retransmitHeadLocked(now); pkt != nil {
			out = append(out, pkt)
		}
	}

	// 2. Zero-window persist probe.
	if c.persistActive && !now.Before(c.persistDue) {
		if c.sndWnd > 0 || (c.sendBuf.Len() == 0 && !c.finQueued) {
			c.persistActive = false
			c.persistBackoff = 0
			c.persistProbes = 0
		} else if c.persistProbes >= tcpMaxRetransmits {
			c.closeLocked(errors.New("netstack: TCP zero-window persist timeout"))
			shouldUnreg = true
		} else {
			c.persistProbes++
			probe := c.buildDataOrCtrlLocked(c.sndUna-1, c.rcvNxt, tcpFlagACK, nil)
			if probe != nil {
				out = append(out, probe)
			}
			c.persistBackoff *= 2
			if c.persistBackoff > tcpPersistMaxDelay {
				c.persistBackoff = tcpPersistMaxDelay
			}
			c.persistDue = now.Add(c.persistBackoff)
		}
	}

	// 3. Delayed ACK.
	if c.pendingACK && !now.Before(c.delACKDue) {
		if pkt := c.buildDataOrCtrlLocked(c.sndNxt, c.rcvNxt, tcpFlagACK, nil); pkt != nil {
			out = append(out, pkt)
		}
	}

	// 4. Keepalive probes (only when nothing is in flight).
	if (c.state == tcpEstablished || c.state == tcpCloseWait) && len(c.unacked) == 0 {
		kaDue := c.lastRecv.Add(tcpKeepaliveIdle + time.Duration(c.kaProbes)*tcpKeepaliveInterval)
		if !now.Before(kaDue) {
			if c.kaProbes >= tcpKeepaliveProbes {
				c.closeLocked(errors.New("netstack: TCP keepalive timeout"))
				shouldUnreg = true
			} else {
				c.kaProbes++
				pkt := c.buildDataOrCtrlLocked(c.sndUna-1, c.rcvNxt, tcpFlagACK, nil)
				if pkt != nil {
					out = append(out, pkt)
				}
			}
		}
	}

	c.rearmTimerLocked(now)
	c.mu.Unlock()

	c.sendPackets(out)
	if shouldUnreg {
		c.readDeadline.Close()
		c.writeDeadline.Close()
		c.unregister()
	}
}

func (c *TCPConn) handleSegment(seg parsedTCPSeg) {
	var out [][]byte
	var acceptL *TCPListener
	shouldUnreg := false
	now := time.Now()

	c.mu.Lock()
	if c.state == tcpClosed {
		c.mu.Unlock()
		return
	}

	// Handle RST first (RFC 9293).
	if seg.flags&tcpFlagRST != 0 {
		if c.state == tcpTimeWait {
			// RFC 1337: ignore RST in TIME_WAIT.
			c.mu.Unlock()
			return
		}
		if c.state == tcpSynSent {
			if seg.flags&tcpFlagACK != 0 && seg.ack == c.sndNxt {
				c.closeLocked(ErrConnRefused)
				shouldUnreg = true
			}
		} else if seg.seq == c.rcvNxt || (seqAfterEq(seg.seq, c.rcvNxt) && seqBefore(seg.seq, c.rcvNxt+uint32(max(tcpRecvBufMax-c.recvBuf.Len(), 1)))) {
			c.closeLocked(ErrConnReset)
			shouldUnreg = true
		}
		c.mu.Unlock()
		if shouldUnreg {
			c.readDeadline.Close()
			c.writeDeadline.Close()
			c.unregister()
		}
		return
	}

	// Handle SYN_SENT state.
	if c.state == tcpSynSent {
		if seg.flags&tcpFlagSYN != 0 && seg.flags&tcpFlagACK != 0 && seg.ack == c.sndNxt {
			var synRTT time.Duration
			if len(c.unacked) > 0 && !c.unacked[0].retransmitted {
				synRTT = now.Sub(c.unacked[0].sentAt)
			}
			c.irs = seg.seq
			c.rcvNxt = seg.seq + 1
			c.sndUna = seg.ack
			c.retransmits = 0
			c.rtoDue = time.Time{}
			c.freeUnackedLocked()
			if synRTT > 0 {
				c.rto.sample(synRTT)
			}
			if seg.opts.hasMSS && int(seg.opts.mss) >= 68 && int(seg.opts.mss) < c.peerMSS {
				c.peerMSS = int(seg.opts.mss)
			}
			if seg.opts.hasWinScale {
				c.winScaleOK = true
				c.sndWinScale = seg.opts.winScale
				c.rcvWinScale = tcpWinScaleShift
			}
			c.sackOK = seg.opts.sackPerm
			if seg.opts.hasTimestamp {
				c.tsOK = true
				c.tsRecent = seg.opts.tsVal
			}
			c.updateEffMSSLocked()
			c.cc = newCubicCC(c.effMSS)
			// Window field in SYN-ACK is never scaled.
			c.sndWnd = uint32(seg.win)
			c.lastPeerWin = seg.win
			c.sndWL1 = seg.seq
			c.sndWL2 = seg.ack
			c.lastRecv = now
			c.kaProbes = 0
			if c.finQueued {
				c.state = tcpFinWait1
			} else {
				c.state = tcpEstablished
			}
			if pkt := c.buildDataOrCtrlLocked(c.sndNxt, c.rcvNxt, tcpFlagACK, nil); pkt != nil {
				out = append(out, pkt)
			}
			if c.finQueued {
				out = append(out, c.flushSendLocked(now)...)
			}
			c.notifyEstablishedLocked()
			c.wakeWrite()
		} else if seg.flags&tcpFlagACK != 0 && seg.ack != c.sndNxt {
			if rst := c.stack.buildTCPPacket(c.key.localIP, c.key.remoteIP, c.key.localPort, c.key.remotePort, seg.ack, 0, tcpFlagRST, 0, nil, nil); rst != nil {
				out = append(out, rst)
			}
		}
		c.rearmTimerLocked(now)
		c.mu.Unlock()
		c.sendPackets(out)
		return
	}

	// Handle SYN_RCVD state strictly: duplicate SYN retransmits SYN-ACK,
	// missing ACK drops, bad ACK sends RST, valid ACK transitions to ESTABLISHED.
	if c.state == tcpSynRcvd {
		if seg.flags&tcpFlagSYN != 0 && seg.flags&tcpFlagACK == 0 && seg.seq == c.irs {
			if pkt := c.retransmitHeadLocked(now); pkt != nil {
				out = append(out, pkt)
			}
			c.rearmTimerLocked(now)
			c.mu.Unlock()
			c.sendPackets(out)
			return
		}
		if seg.flags&tcpFlagACK == 0 {
			c.mu.Unlock()
			return
		}
		if seg.ack != c.sndNxt {
			if rst := c.stack.buildTCPPacket(c.key.localIP, c.key.remoteIP, c.key.localPort, c.key.remotePort, seg.ack, 0, tcpFlagRST, 0, nil, nil); rst != nil {
				out = append(out, rst)
			}
			c.mu.Unlock()
			c.sendPackets(out)
			return
		}
		var synRTT time.Duration
		if len(c.unacked) > 0 && !c.unacked[0].retransmitted {
			synRTT = now.Sub(c.unacked[0].sentAt)
		}
		c.sndUna = seg.ack
		c.retransmits = 0
		c.rtoDue = time.Time{}
		c.freeUnackedLocked()
		if synRTT > 0 {
			c.rto.sample(synRTT)
		}
		c.sndWnd = c.scaledPeerWinLocked(seg.win)
		c.lastPeerWin = seg.win
		c.sndWL1 = seg.seq
		c.sndWL2 = seg.ack
		c.lastRecv = now
		c.kaProbes = 0
		if c.tsOK && seg.opts.hasTimestamp {
			c.tsRecent = seg.opts.tsVal
		}
		c.state = tcpEstablished
		c.releaseSynCountLocked()
		c.notifyEstablishedLocked()
		if c.listener != nil && !c.acceptedSent {
			c.acceptedSent = true
			acceptL = c.listener
		}
		// Allow piggybacked data/FIN on the 3rd handshake packet below.
	} else {
		// RFC 9293 §3.10.7.4 Step-1 segment acceptability check.
		segLen := uint32(len(seg.data))
		if seg.flags&tcpFlagSYN != 0 {
			segLen++
		}
		if seg.flags&tcpFlagFIN != 0 {
			segLen++
		}
		rcvWnd := uint32(max(tcpRecvBufMax-c.recvBuf.Len(), 0))
		var acceptable bool
		if segLen == 0 && rcvWnd == 0 {
			acceptable = seg.seq == c.rcvNxt
		} else if segLen == 0 {
			acceptable = seqAfterEq(seg.seq, c.rcvNxt) && seqBefore(seg.seq, c.rcvNxt+rcvWnd)
		} else if rcvWnd > 0 {
			end := seg.seq + segLen - 1
			acceptable = (seqAfterEq(seg.seq, c.rcvNxt) && seqBefore(seg.seq, c.rcvNxt+rcvWnd)) ||
				(seqAfterEq(end, c.rcvNxt) && seqBefore(end, c.rcvNxt+rcvWnd))
		}
		if !acceptable {
			if c.state == tcpTimeWait && seg.flags&tcpFlagFIN != 0 {
				c.timeWaitDue = now.Add(tcpTimeWaitDelay)
			}
			if pkt := c.buildDataOrCtrlLocked(c.sndNxt, c.rcvNxt, tcpFlagACK, nil); pkt != nil {
				out = append(out, pkt)
			}
			c.rearmTimerLocked(now)
			c.mu.Unlock()
			c.sendPackets(out)
			return
		}

		c.lastRecv = now
		c.kaProbes = 0

		// RFC 7323 §4.3 timestamp update.
		if c.tsOK && seg.opts.hasTimestamp {
			if seqBeforeEq(seg.seq, c.lastAckSent) && (seg.seq == c.lastAckSent || seqAfter(seg.seq+segLen, c.lastAckSent)) {
				c.tsRecent = seg.opts.tsVal
			}
		}

		// Duplicate SYN in synchronized state gets an immediate challenge ACK.
		if seg.flags&tcpFlagSYN != 0 {
			if pkt := c.buildDataOrCtrlLocked(c.sndNxt, c.rcvNxt, tcpFlagACK, nil); pkt != nil {
				out = append(out, pkt)
			}
			c.rearmTimerLocked(now)
			c.mu.Unlock()
			c.sendPackets(out)
			return
		}

		// Process ACK for states past SYN_RCVD.
		if seg.flags&tcpFlagACK != 0 {
			ackOut, unreg := c.processACKLocked(seg, now)
			out = append(out, ackOut...)
			if unreg {
				shouldUnreg = true
			}
		}
	}

	// Process payload data and FIN (including retransmitted FIN in TIME_WAIT).
	if c.state != tcpClosed {
		if len(seg.data) > 0 && c.localClosed {
			// RFC 9293: new data arriving after full Close() triggers RST.
			if rst := c.stack.buildTCPPacket(c.key.localIP, c.key.remoteIP, c.key.localPort, c.key.remotePort, c.sndNxt, c.rcvNxt, tcpFlagRST|tcpFlagACK, 0, nil, nil); rst != nil {
				out = append(out, rst)
			}
			c.closeLocked(net.ErrClosed)
			shouldUnreg = true
		} else if len(seg.data) > 0 || seg.flags&tcpFlagFIN != 0 {
			c.processDataAndFINLocked(seg, now)
		}
	}

	// Flush pending outbound segments if window/cwnd permits.
	if c.state == tcpEstablished || c.state == tcpCloseWait || c.state == tcpFinWait1 || c.state == tcpClosing || c.state == tcpLastAck {
		out = append(out, c.flushSendLocked(now)...)
	}

	// Send immediate ACK if required (FIN, OOO, 2 full segs, or large window opening).
	if c.pendingACK && !c.delACKDue.IsZero() && !now.Before(c.delACKDue) {
		if pkt := c.buildDataOrCtrlLocked(c.sndNxt, c.rcvNxt, tcpFlagACK, nil); pkt != nil {
			out = append(out, pkt)
		}
	}

	c.rearmTimerLocked(now)
	c.mu.Unlock()

	c.sendPackets(out)
	if acceptL != nil {
		acceptL.mu.Lock()
		if acceptL.closed {
			acceptL.mu.Unlock()
			_ = c.Close()
		} else {
			select {
			case acceptL.accept <- c:
				acceptL.mu.Unlock()
			default:
				acceptL.mu.Unlock()
				c.abort(ErrConnReset)
			}
		}
	}
	if shouldUnreg {
		c.readDeadline.Close()
		c.writeDeadline.Close()
		c.unregister()
	}
}

func (c *TCPConn) scaledPeerWinLocked(win uint16) uint32 {
	if c.winScaleOK {
		return uint32(win) << c.sndWinScale
	}
	return uint32(win)
}

func (c *TCPConn) processACKLocked(seg parsedTCPSeg, now time.Time) ([][]byte, bool) {
	var out [][]byte
	shouldUnreg := false

	if seqAfter(seg.ack, c.sndNxt) {
		// ACK for unsent data; send dup ACK with current rcvNxt without updating window.
		if pkt := c.buildDataOrCtrlLocked(c.sndNxt, c.rcvNxt, tcpFlagACK, nil); pkt != nil {
			out = append(out, pkt)
		}
		return out, shouldUnreg
	}

	// Update send window if segment is newer or matches.
	winUnchanged := seg.win == c.lastPeerWin
	if seqBefore(c.sndWL1, seg.seq) || (c.sndWL1 == seg.seq && seqBeforeEq(c.sndWL2, seg.ack)) {
		c.sndWnd = c.scaledPeerWinLocked(seg.win)
		c.lastPeerWin = seg.win
		c.sndWL1 = seg.seq
		c.sndWL2 = seg.ack
		if c.sndWnd > 0 {
			c.persistActive = false
			c.persistBackoff = 0
			c.persistProbes = 0
		}
	}

	// Record SACK blocks.
	sackAdded := false
	if c.sackOK && seg.opts.numSACK > 0 {
		for b := range seg.opts.numSACK {
			blk := seg.opts.sackBlocks[b]
			for i := range c.unacked {
				s := &c.unacked[i]
				if !s.sacked && seqAfterEq(s.seq, blk.start) && seqBeforeEq(s.endSeq, blk.end) {
					s.sacked = true
					sackAdded = true
				}
			}
		}
	}

	if seqAfter(seg.ack, c.sndUna) {
		// Cumulative ACK advanced.
		ackedBytes := int(seg.ack - c.sndUna)
		c.sndUna = seg.ack
		c.retransmits = 0

		var rttSample time.Duration
		if c.tsOK && seg.opts.hasTimestamp && seg.opts.tsEcr != 0 {
			if delta := int32(tcpNowTS() - seg.opts.tsEcr); delta > 0 {
				rttSample = time.Duration(delta) * time.Millisecond
			}
		}
		dropIdx := 0
		for dropIdx < len(c.unacked) && seqBeforeEq(c.unacked[dropIdx].endSeq, seg.ack) {
			u := &c.unacked[dropIdx]
			if rttSample == 0 && !c.tsOK && !u.retransmitted && !c.inRecovery {
				rttSample = now.Sub(u.sentAt)
			}
			if u.flags&tcpFlagFIN != 0 {
				c.finSent = true
				switch c.state {
				case tcpFinWait1:
					c.state = tcpFinWait2
					c.finWait2Due = now.Add(tcpFinWait2Timeout)
				case tcpClosing:
					c.state = tcpTimeWait
					c.timeWaitDue = now.Add(tcpTimeWaitDelay)
				case tcpLastAck:
					c.closeLocked(io.EOF)
					return out, true
				}
			}
			if u.data != nil {
				pool.PutBuffer(u.data)
				u.data = nil
			}
			dropIdx++
		}
		if dropIdx > 0 && dropIdx <= len(c.unacked) {
			remaining := copy(c.unacked, c.unacked[dropIdx:])
			for i := remaining; i < len(c.unacked); i++ {
				c.unacked[i] = tcpSegOut{}
			}
			c.unacked = c.unacked[:remaining]
		}
		// Trim partially-ACKed head segment without losing original pooled buffer head.
		if len(c.unacked) > 0 && seqAfter(seg.ack, c.unacked[0].seq) && seqBefore(seg.ack, c.unacked[0].endSeq) && c.unacked[0].flags&tcpFlagSYN == 0 {
			u := &c.unacked[0]
			adv := int(seg.ack - u.seq)
			u.seq = seg.ack
			u.off += adv
			if u.off > len(u.data) {
				u.off = len(u.data)
			}
		}
		if len(c.unacked) > 0 {
			c.rtoDue = now.Add(c.rto.current())
		} else {
			c.rtoDue = time.Time{}
		}

		// Handle partial ACK vs full recovery exit.
		wasInRecovery := c.inRecovery
		if c.inRecovery {
			if seqAfterEq(seg.ack, c.recoverSeq) {
				c.inRecovery = false
				c.dupACKs = 0
			} else if len(c.unacked) > 0 {
				// Partial ACK: retransmit the next unacked segment immediately (RFC 6582 / RFC 6675).
				if pkt := c.retransmitHeadLocked(now); pkt != nil {
					out = append(out, pkt)
				}
			}
		} else {
			c.dupACKs = 0
		}

		if rttSample > 0 {
			c.rto.sample(rttSample)
		}
		if !wasInRecovery || !c.inRecovery {
			c.cc.onACK(ackedBytes, rttSample, now)
		}
		c.wakeWrite()
		return out, shouldUnreg
	}

	// Duplicate ACK handling (Fast Retransmit + SACK loss detection, RFC 5681 §2).
	if seg.ack == c.sndUna && (winUnchanged || sackAdded) && len(seg.data) == 0 && seg.flags&tcpFlagFIN == 0 && len(c.unacked) > 0 {
		if winUnchanged {
			c.dupACKs++
		}
		sackedAfterHole := 0
		for i := 1; i < len(c.unacked); i++ {
			if c.unacked[i].sacked {
				sackedAfterHole++
			}
		}
		trigger := (!c.inRecovery && (c.dupACKs == 3 || (sackAdded && sackedAfterHole >= 3)))
		if trigger {
			c.inRecovery = true
			c.recoverSeq = c.sndNxt
			c.cc.onLoss(now)
			if pkt := c.retransmitHeadLocked(now); pkt != nil {
				out = append(out, pkt)
			}
		}
	}
	return out, shouldUnreg
}

func (c *TCPConn) processDataAndFINLocked(seg parsedTCPSeg, now time.Time) {
	if c.state == tcpTimeWait {
		c.pendingACK = true
		c.delACKDue = now
		c.timeWaitDue = now.Add(tcpTimeWaitDelay)
		return
	}
	rcvSpace := tcpRecvBufMax - c.recvBuf.Len()
	if rcvSpace < 0 {
		rcvSpace = 0
	}
	rcvEnd := c.rcvNxt + uint32(rcvSpace)
	data := seg.data
	seq := seg.seq
	hasFIN := seg.flags&tcpFlagFIN != 0

	// Trim leading bytes already received (uint32-safe against >2GiB wrap).
	if seqBefore(seq, c.rcvNxt) {
		trimU := c.rcvNxt - seq
		if trimU < uint32(len(data)) {
			data = data[int(trimU):]
			seq = c.rcvNxt
		} else {
			if trimU > uint32(len(data)) {
				hasFIN = false
			}
			data = nil
			seq = c.rcvNxt
		}
	}
	// Trim trailing bytes beyond advertised window.
	if len(data) > 0 {
		if seqAfterEq(seq, rcvEnd) {
			data = nil
			hasFIN = false
		} else if seqAfter(seq+uint32(len(data)), rcvEnd) {
			keep := int(rcvEnd - seq)
			data = data[:keep]
			hasFIN = false
		}
	}

	if hasFIN && !c.finReceived {
		finSeq := seq + uint32(len(data))
		if (rcvSpace == 0 && finSeq == c.rcvNxt) || (rcvSpace > 0 && seqAfterEq(finSeq, c.rcvNxt) && seqBeforeEq(finSeq, rcvEnd)) {
			c.finReceived = true
			c.finSeq = finSeq
		}
	}

	if len(data) > 0 {
		if seq == c.rcvNxt {
			if !c.readClosed {
				_, _ = c.recvBuf.Write(data)
			}
			c.rcvNxt += uint32(len(data))
			c.drainOOOLocked()
			c.wakeRead()
			if len(data) >= c.effMSS {
				c.fullSegsSince++
			}
			if len(c.ooo) > 0 || c.fullSegsSince >= 2 || seg.flags&tcpFlagPSH != 0 {
				c.pendingACK = true
				c.delACKDue = now
			} else if !c.pendingACK {
				c.pendingACK = true
				c.delACKDue = now.Add(tcpDelayedACKDelay)
			}
		} else if !c.readClosed {
			// Out-of-order segment: insert into bounded reassembly queue and send immediate dup ACK with SACK.
			c.insertOOOLocked(seq, data)
			c.pendingACK = true
			c.delACKDue = now
		}
	}

	// Process FIN once all preceding bytes have arrived.
	if c.finReceived && c.rcvNxt == c.finSeq && !c.peerClosed {
		c.peerClosed = true
		c.rcvNxt++
		c.pendingACK = true
		c.delACKDue = now
		c.wakeRead()
		switch c.state {
		case tcpEstablished:
			c.state = tcpCloseWait
		case tcpFinWait1:
			c.state = tcpClosing
		case tcpFinWait2:
			c.state = tcpTimeWait
			c.timeWaitDue = now.Add(tcpTimeWaitDelay)
		}
	}
}

func (c *TCPConn) insertOOOLocked(seq uint32, data []byte) {
	if len(data) == 0 || len(c.ooo) >= tcpMaxOOO {
		return
	}
	end := seq + uint32(len(data))
	// Check duplicate/fully-covered segment.
	for i := range c.ooo {
		s := c.ooo[i]
		sEnd := s.seq + uint32(len(s.data))
		if seqAfterEq(seq, s.seq) && seqBeforeEq(end, sEnd) {
			return
		}
	}
	buf := pool.GetBuffer(len(data))
	copy(buf, data)
	seg := tcpOOOSeg{seq: seq, data: buf}
	// Insertion sort keeps c.ooo ordered with zero closure/reflect allocations.
	c.ooo = append(c.ooo, seg)
	i := len(c.ooo) - 1
	for i > 0 && seqBefore(seg.seq, c.ooo[i-1].seq) {
		c.ooo[i] = c.ooo[i-1]
		i--
	}
	c.ooo[i] = seg
	c.rebuildSACKsLocked(sackBlock{start: seq, end: end})
}

func (c *TCPConn) drainOOOLocked() {
	if len(c.ooo) == 0 {
		return
	}
	out := 0
	for i := range c.ooo {
		seg := c.ooo[i]
		sEnd := seg.seq + uint32(len(seg.data))
		if seqBeforeEq(sEnd, c.rcvNxt) {
			pool.PutBuffer(seg.data)
			continue
		}
		if seqBeforeEq(seg.seq, c.rcvNxt) {
			off := int(c.rcvNxt - seg.seq)
			avail := tcpRecvBufMax - c.recvBuf.Len()
			if avail <= 0 {
				c.ooo[out] = seg
				out++
				continue
			}
			chunk := seg.data[off:]
			if len(chunk) > avail {
				chunk = chunk[:avail]
			}
			if !c.readClosed {
				_, _ = c.recvBuf.Write(chunk)
			}
			c.rcvNxt += uint32(len(chunk))
			if off+len(chunk) < len(seg.data) {
				rem := seg.data[off+len(chunk):]
				nb := pool.GetBuffer(len(rem))
				copy(nb, rem)
				pool.PutBuffer(seg.data)
				c.ooo[out] = tcpOOOSeg{seq: c.rcvNxt, data: nb}
				out++
				continue
			}
			pool.PutBuffer(seg.data)
			continue
		}
		c.ooo[out] = seg
		out++
	}
	for i := out; i < len(c.ooo); i++ {
		c.ooo[i] = tcpOOOSeg{}
	}
	c.ooo = c.ooo[:out]
	c.rebuildSACKsLocked(sackBlock{})
}

func (c *TCPConn) rebuildSACKsLocked(recent sackBlock) {
	if len(c.ooo) == 0 {
		c.numSACK = 0
		return
	}
	var merged [tcpMaxOOO]sackBlock
	nm := 0
	for _, seg := range c.ooo {
		s := seg.seq
		e := seg.seq + uint32(len(seg.data))
		if nm == 0 || seqAfter(s, merged[nm-1].end) {
			merged[nm] = sackBlock{start: s, end: e}
			nm++
		} else if seqAfter(e, merged[nm-1].end) {
			merged[nm-1].end = e
		}
	}
	// RFC 2018 §4: place the block covering the most recently arrived segment first.
	if seqAfter(recent.end, recent.start) && nm > 1 {
		for i := range nm {
			if seqBeforeEq(merged[i].start, recent.start) && seqAfterEq(merged[i].end, recent.end) {
				b := merged[i]
				copy(merged[1:i+1], merged[:i])
				merged[0] = b
				break
			}
		}
	}
	if nm > tcpMaxSACKBlocks {
		nm = tcpMaxSACKBlocks
	}
	copy(c.sacks[:], merged[:nm])
	c.numSACK = nm
}

func (c *TCPConn) flushSendLocked(now time.Time) [][]byte {
	var out [][]byte
	if c.state != tcpEstablished && c.state != tcpCloseWait && c.state != tcpFinWait1 && c.state != tcpClosing && c.state != tcpLastAck {
		return nil
	}
	var inFlight int
	for i := range c.unacked {
		u := &c.unacked[i]
		if !u.sacked && !u.lost {
			inFlight += int(u.endSeq - u.seq)
		}
	}
	seqFlight := int(c.sndNxt - c.sndUna)
	if seqFlight < 0 {
		seqFlight = 0
	}
	if inFlight == 0 {
		c.cc.maybeRestartIdle(now, c.rto.current())
	}
	wndAvail := int(c.sndWnd) - seqFlight
	ccAvail := c.cc.window() - inFlight
	avail := min(wndAvail, ccAvail)

	if c.sndWnd == 0 && (c.sendBuf.Len() > 0 || c.finQueued) {
		if !c.persistActive {
			c.persistActive = true
			c.persistBackoff = tcpPersistMinDelay
			c.persistDue = now.Add(c.persistBackoff)
		}
		return nil
	}

	consumed := false
	for avail > 0 && c.sendBuf.Len() > 0 {
		chunkLen := min(c.sendBuf.Len(), c.effMSS, avail)
		src := c.sendBuf.Bytes()[:chunkLen]
		flags := tcpFlagACK
		if chunkLen == c.sendBuf.Len() {
			flags |= tcpFlagPSH
		}
		seq := c.sndNxt
		pkt := c.buildDataOrCtrlLocked(seq, c.rcvNxt, flags, src)
		if pkt == nil {
			break
		}
		data := pool.GetBuffer(chunkLen)
		copy(data, src)
		c.sendBuf.Next(chunkLen)
		if c.sendBuf.Len() == 0 {
			c.sendBuf.Reset()
		}
		consumed = true
		c.sndNxt += uint32(chunkLen)
		c.unacked = append(c.unacked, tcpSegOut{
			seq:    seq,
			endSeq: seq + uint32(chunkLen),
			flags:  flags,
			data:   data,
			sentAt: now,
		})
		if c.rtoDue.IsZero() {
			c.rtoDue = now.Add(c.rto.current())
		}
		c.cc.lastSend = now
		avail -= chunkLen
		out = append(out, pkt)
	}
	if consumed {
		c.wakeWrite()
	}

	if c.finQueued && !c.finSent && c.sendBuf.Len() == 0 {
		// Ensure we only queue one FIN segment in unacked.
		alreadyQueued := false
		for i := range c.unacked {
			if c.unacked[i].flags&tcpFlagFIN != 0 {
				alreadyQueued = true
				break
			}
		}
		if !alreadyQueued {
			seq := c.sndNxt
			pkt := c.buildDataOrCtrlLocked(seq, c.rcvNxt, tcpFlagFIN|tcpFlagACK, nil)
			if pkt != nil {
				c.sndNxt++
				c.unacked = append(c.unacked, tcpSegOut{
					seq:    seq,
					endSeq: seq + 1,
					flags:  tcpFlagFIN | tcpFlagACK,
					sentAt: now,
				})
				if c.rtoDue.IsZero() {
					c.rtoDue = now.Add(c.rto.current())
				}
				c.cc.lastSend = now
				out = append(out, pkt)
			}
		}
	}
	return out
}

func (c *TCPConn) Read(p []byte) (int, error) {
	select {
	case <-c.readDeadline.Wait():
		return 0, os.ErrDeadlineExceeded
	default:
	}
	for {
		var winUpdate []byte
		c.mu.Lock()
		if c.localClosed {
			c.mu.Unlock()
			return 0, net.ErrClosed
		}
		if c.recvBuf.Len() > 0 {
			n, _ := c.recvBuf.Read(p)
			if c.recvBuf.Len() == 0 {
				c.recvBuf.Reset()
			}
			now := time.Now()
			if len(c.ooo) > 0 && !c.readClosed {
				c.drainOOOLocked()
			}
			finTransitioned := false
			if c.finReceived && c.rcvNxt == c.finSeq && !c.peerClosed {
				c.peerClosed = true
				finTransitioned = true
				c.rcvNxt++
				c.pendingACK = true
				c.delACKDue = now
				switch c.state {
				case tcpEstablished:
					c.state = tcpCloseWait
				case tcpFinWait1:
					c.state = tcpClosing
				case tcpFinWait2:
					c.state = tcpTimeWait
					c.timeWaitDue = now.Add(tcpTimeWaitDelay)
				}
			}
			avail := tcpRecvBufMax - c.recvBuf.Len()
			prevAcked := c.lastAckedWin
			minOpen := min(c.effMSS, tcpRecvBufMax/2)
			reopenedZero := prevAcked == 0 && avail >= minOpen
			bigIncrease := avail-int(prevAcked) >= max(2*c.effMSS, tcpRecvBufMax/4)
			sendWin := c.state != tcpTimeWait && (reopenedZero || bigIncrease || (c.pendingACK && !c.delACKDue.IsZero() && !now.Before(c.delACKDue)))
			if c.state != tcpClosed && (finTransitioned || sendWin) {
				winUpdate = c.buildDataOrCtrlLocked(c.sndNxt, c.rcvNxt, tcpFlagACK, nil)
				c.rearmTimerLocked(now)
			}
			c.mu.Unlock()
			if winUpdate != nil {
				_ = c.stack.sendPacket(winUpdate)
				pool.PutBuffer(winUpdate)
			}
			return n, nil
		}
		if c.peerClosed || c.readClosed {
			c.mu.Unlock()
			return 0, io.EOF
		}
		if c.state == tcpClosed {
			err := c.err
			if err == nil {
				err = io.EOF
			}
			c.mu.Unlock()
			return 0, err
		}
		c.mu.Unlock()

		dl := c.readDeadline.Wait()
		select {
		case <-dl:
			return 0, os.ErrDeadlineExceeded
		case <-c.done:
			continue
		case <-c.readClosedCh:
			continue
		case <-c.readNotify:
		}
	}
}

func (c *TCPConn) Write(p []byte) (int, error) {
	select {
	case <-c.writeDeadline.Wait():
		return 0, os.ErrDeadlineExceeded
	default:
	}
	if len(p) == 0 {
		return 0, nil
	}
	written := 0
	for written < len(p) {
		var out [][]byte
		c.mu.Lock()
		if c.localClosed || c.writeClosed || c.state == tcpFinWait1 || c.state == tcpFinWait2 || c.state == tcpClosing || c.state == tcpLastAck || c.state == tcpTimeWait {
			c.mu.Unlock()
			return written, net.ErrClosed
		}
		if c.state == tcpClosed {
			err := c.err
			if err == nil {
				err = net.ErrClosed
			}
			c.mu.Unlock()
			return written, err
		}
		space := tcpSendBufMax - c.sendBuf.Len()
		if space > 0 {
			n := min(space, len(p)-written)
			_, _ = c.sendBuf.Write(p[written : written+n])
			written += n
			now := time.Now()
			out = c.flushSendLocked(now)
			c.rearmTimerLocked(now)
			c.mu.Unlock()
			c.sendPackets(out)
			continue
		}
		c.mu.Unlock()

		dl := c.writeDeadline.Wait()
		select {
		case <-dl:
			return written, os.ErrDeadlineExceeded
		case <-c.done:
			continue
		case <-c.writeClosedCh:
			continue
		case <-c.wNotify:
		}
	}
	return written, nil
}

func (c *TCPConn) CloseWrite() error {
	var out [][]byte
	c.mu.Lock()
	if c.writeClosed || c.state == tcpClosed || c.state == tcpTimeWait {
		c.mu.Unlock()
		return nil
	}
	c.writeClosed = true
	c.finQueued = true
	c.closeWriteChLocked()
	switch c.state {
	case tcpEstablished:
		c.state = tcpFinWait1
	case tcpCloseWait:
		c.state = tcpLastAck
	}
	now := time.Now()
	out = c.flushSendLocked(now)
	c.rearmTimerLocked(now)
	c.mu.Unlock()
	c.sendPackets(out)
	return nil
}

func (c *TCPConn) CloseRead() error {
	c.mu.Lock()
	c.readClosed = true
	c.recvBuf.Reset()
	c.freeOOOLocked()
	c.closeReadChLocked()
	c.wakeRead()
	c.mu.Unlock()
	return nil
}

func (c *TCPConn) Close() error {
	var rst []byte
	var out [][]byte
	shouldUnreg := false
	c.mu.Lock()
	c.localClosed = true
	c.readClosed = true
	hasUnread := c.recvBuf.Len() > 0
	c.recvBuf.Reset()
	c.freeOOOLocked()
	c.closeReadChLocked()
	c.closeWriteChLocked()
	if hasUnread && c.state != tcpClosed && c.state != tcpTimeWait {
		if c.state != tcpSynSent {
			rst = c.stack.buildTCPPacket(c.key.localIP, c.key.remoteIP, c.key.localPort, c.key.remotePort, c.sndNxt, c.rcvNxt, tcpFlagRST|tcpFlagACK, 0, nil, nil)
		}
		c.closeLocked(net.ErrClosed)
		shouldUnreg = true
	} else if !c.writeClosed && c.state != tcpClosed && c.state != tcpTimeWait {
		c.writeClosed = true
		c.finQueued = true
		switch c.state {
		case tcpEstablished:
			c.state = tcpFinWait1
		case tcpCloseWait:
			c.state = tcpLastAck
		}
		now := time.Now()
		out = c.flushSendLocked(now)
		c.rearmTimerLocked(now)
	}
	c.mu.Unlock()

	if rst != nil {
		_ = c.stack.sendPacket(rst)
		pool.PutBuffer(rst)
	}
	c.sendPackets(out)
	c.readDeadline.Close()
	c.writeDeadline.Close()
	if shouldUnreg {
		c.unregister()
	}
	return nil
}

func (c *TCPConn) LocalAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(c.key.localIP, c.key.localPort))
}

func (c *TCPConn) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(c.key.remoteIP, c.key.remotePort))
}

func (c *TCPConn) SetDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	c.writeDeadline.Set(t)
	return nil
}

func (c *TCPConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *TCPConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.Set(t)
	return nil
}
