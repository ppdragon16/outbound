package wireguard

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/direct"
	"golang.org/x/crypto/chacha20poly1305"
)

const peerTxQueueCap = 64

// Peer holds the cryptographic, routing, endpoint, and timer state for one WireGuard peer.
type Peer struct {
	dev                 *Device
	publicKey           Key
	presharedKey        Key
	allowedIPs          []netip.Prefix
	persistentKeepalive time.Duration
	reserved            [3]byte
	endpointRaw         string

	hs      handshake
	cookies cookieGenerator

	kpMu     sync.RWMutex
	current  *keypair
	previous *keypair
	next     atomic.Pointer[keypair]

	epMu        sync.RWMutex
	resolveMu   sync.Mutex // serializes domain peer DNS refresh (singleflight)
	endpoint    netip.AddrPort
	isDomain    bool
	candidates  []netip.AddrPort
	candIdx     int
	lastResolve time.Time

	txMu    sync.Mutex
	txQueue [][]byte // pooled packets waiting for handshake completion

	timerMu           sync.Mutex
	stopped           bool
	handshakeAttempts int
	handshakeGen      uint64
	handshakeTimer    *time.Timer
	keepaliveTimer    *time.Timer
	persistentKATimer *time.Timer
	rekeyTimer        *time.Timer
	lastSentData      atomic.Int64 // unix nanos
	lastRecvData      atomic.Int64 // unix nanos
	needNewHandshake  atomic.Bool
	sentLastHandshake atomic.Int64 // unix nanos
}

func newPeer(dev *Device, cfg PeerConfig) (*Peer, error) {
	ss, err := SharedSecret(dev.privateKey, cfg.PublicKey)
	if err != nil {
		return nil, err
	}
	p := &Peer{
		dev:                 dev,
		publicKey:           cfg.PublicKey,
		presharedKey:        cfg.PresharedKey,
		allowedIPs:          cfg.AllowedIPs,
		persistentKeepalive: cfg.PersistentKeepalive,
		reserved:            cfg.Reserved,
		endpointRaw:         cfg.Endpoint,
	}
	p.hs.remoteStatic = cfg.PublicKey
	p.hs.presharedKey = cfg.PresharedKey
	p.hs.precomputedStaticStatic = ss
	p.cookies.init(cfg.PublicKey)

	if cfg.Endpoint != "" {
		if ap, perr := netip.ParseAddrPort(cfg.Endpoint); perr == nil {
			p.endpoint = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		} else {
			p.isDomain = true
		}
	}
	return p, nil
}

func (p *Peer) startTimers() {
	if p.persistentKeepalive > 0 && p.endpointRaw != "" {
		p.timerMu.Lock()
		if !p.stopped {
			p.persistentKATimer = time.AfterFunc(p.persistentKeepalive, p.onPersistentKeepalive)
		}
		p.timerMu.Unlock()
	}
}

func (p *Peer) stopTimers() {
	p.timerMu.Lock()
	p.stopped = true
	if p.handshakeTimer != nil {
		p.handshakeTimer.Stop()
		p.handshakeTimer = nil
	}
	if p.keepaliveTimer != nil {
		p.keepaliveTimer.Stop()
		p.keepaliveTimer = nil
	}
	if p.persistentKATimer != nil {
		p.persistentKATimer.Stop()
		p.persistentKATimer = nil
	}
	if p.rekeyTimer != nil {
		p.rekeyTimer.Stop()
		p.rekeyTimer = nil
	}
	p.timerMu.Unlock()

	p.txMu.Lock()
	for _, b := range p.txQueue {
		pool.PutBuffer(b)
	}
	p.txQueue = nil
	p.txMu.Unlock()
}

func (p *Peer) getEndpoint() netip.AddrPort {
	p.epMu.RLock()
	ep := p.endpoint
	p.epMu.RUnlock()
	return ep
}

func (p *Peer) setEndpoint(ep netip.AddrPort) {
	if !ep.IsValid() {
		return
	}
	ep = netip.AddrPortFrom(ep.Addr().Unmap(), ep.Port())
	p.epMu.Lock()
	p.endpoint = ep
	if p.isDomain && len(p.candidates) > 0 {
		p.candidates[p.candIdx%len(p.candidates)] = ep
	}
	p.epMu.Unlock()
}

func (p *Peer) resolveEndpoint(ctx context.Context, forceRotate bool) (netip.AddrPort, error) {
	p.epMu.Lock()
	if !p.isDomain {
		ep := p.endpoint
		p.epMu.Unlock()
		return ep, nil
	}
	now := time.Now()
	stale := p.lastResolve.IsZero() || now.Sub(p.lastResolve) >= p.dev.refreshInterval
	if !stale && !forceRotate && p.endpoint.IsValid() {
		ep := p.endpoint
		p.epMu.Unlock()
		return ep, nil
	}
	if forceRotate && !stale && len(p.candidates) > 1 {
		p.candIdx = (p.candIdx + 1) % len(p.candidates)
		ep := p.candidates[p.candIdx]
		p.endpoint = ep
		p.epMu.Unlock()
		return ep, nil
	}
	raw := p.endpointRaw
	p.epMu.Unlock()

	// Singleflight DNS refresh so concurrent packets don't stampede DNS.
	p.resolveMu.Lock()
	defer p.resolveMu.Unlock()

	p.epMu.Lock()
	now = time.Now()
	stale = p.lastResolve.IsZero() || now.Sub(p.lastResolve) >= p.dev.refreshInterval
	if !stale && !forceRotate && p.endpoint.IsValid() {
		ep := p.endpoint
		p.epMu.Unlock()
		return ep, nil
	}
	p.epMu.Unlock()

	addrs, err := direct.ResolveUDPAddrsWithDialer(ctx, p.dev.parentDialer, raw)
	p.epMu.Lock()
	defer p.epMu.Unlock()
	if err != nil || len(addrs) == 0 {
		if p.endpoint.IsValid() {
			return p.endpoint, nil
		}
		if err != nil {
			return netip.AddrPort{}, err
		}
		return netip.AddrPort{}, net.ErrClosed
	}
	cands := make([]netip.AddrPort, 0, len(addrs))
	for _, a := range addrs {
		if ua, ok := a.(*net.UDPAddr); ok && ua != nil {
			ap := ua.AddrPort()
			cands = append(cands, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
		}
	}
	if len(cands) == 0 {
		return p.endpoint, nil
	}
	p.candidates = cands
	p.lastResolve = now
	if forceRotate && len(cands) > 1 {
		p.candIdx = (p.candIdx + 1) % len(cands)
	} else {
		p.candIdx = 0
	}
	p.endpoint = cands[p.candIdx]
	return p.endpoint, nil
}

func (p *Peer) currentKeypair() *keypair {
	p.kpMu.RLock()
	kp := p.current
	p.kpMu.RUnlock()
	return kp
}

func (p *Peer) keypairUsableForSend(kp *keypair, now time.Time) bool {
	if kp == nil {
		return false
	}
	if kp.sendNonce.Load() >= rejectAfterMessages {
		return false
	}
	if now.Sub(kp.created) >= rejectAfterTime {
		return false
	}
	return true
}

func (p *Peer) keypairNeedsRekey(kp *keypair, now time.Time) bool {
	if kp == nil {
		return true
	}
	if kp.sendNonce.Load() >= rekeyAfterMessages {
		return true
	}
	if kp.isInitiator && now.Sub(kp.created) >= rekeyAfterTime {
		return true
	}
	return false
}

func (p *Peer) enqueuePacket(pkt []byte) {
	p.txMu.Lock()
	if len(p.txQueue) >= peerTxQueueCap {
		// Drop oldest queued packet to keep latency bounded.
		pool.PutBuffer(p.txQueue[0])
		copy(p.txQueue, p.txQueue[1:])
		p.txQueue[len(p.txQueue)-1] = nil
		p.txQueue = p.txQueue[:len(p.txQueue)-1]
	}
	cp := pool.GetBuffer(len(pkt))
	copy(cp, pkt)
	p.txQueue = append(p.txQueue, cp)
	p.txMu.Unlock()
}

func (p *Peer) flushQueuedPackets() {
	p.txMu.Lock()
	if len(p.txQueue) == 0 {
		p.txMu.Unlock()
		return
	}
	q := p.txQueue
	p.txQueue = nil
	p.txMu.Unlock()

	for _, pkt := range q {
		_ = p.sendIPPacket(pkt)
		pool.PutBuffer(pkt)
	}
}

func (p *Peer) sendIPPacket(pkt []byte) error {
	now := time.Now()
	kp := p.currentKeypair()
	if !p.keypairUsableForSend(kp, now) {
		p.enqueuePacket(pkt)
		p.sendHandshakeInitiation(false)
		return nil
	}
	if err := p.encryptAndSend(kp, pkt, now); err != nil {
		return err
	}
	if p.keypairNeedsRekey(kp, now) || p.needNewHandshake.Load() {
		p.sendHandshakeInitiation(false)
	}
	return nil
}

func (p *Peer) sendKeepalive() {
	now := time.Now()
	kp := p.currentKeypair()
	if !p.keypairUsableForSend(kp, now) {
		return
	}
	_ = p.encryptAndSend(kp, nil, now)
}

func (p *Peer) encryptAndSend(kp *keypair, plaintext []byte, now time.Time) error {
	ep, err := p.resolveEndpoint(p.dev.ctx, false)
	if err != nil || !ep.IsValid() {
		return err
	}
	nonce := kp.sendNonce.Add(1) - 1
	if nonce >= rejectAfterMessages {
		p.sendHandshakeInitiation(false)
		return nil
	}
	// WireGuard pads transport plaintext to a multiple of 16 bytes, capped at
	// the interface MTU when len(plaintext) <= MTU (matching wireguard-go).
	paddedLen := len(plaintext)
	if paddedLen > 0 && paddedLen%paddingMultiple != 0 {
		paddedLen += paddingMultiple - (paddedLen % paddingMultiple)
		if mtu := p.dev.stack.MTU(); len(plaintext) <= mtu && paddedLen > mtu {
			paddedLen = mtu
		}
	}
	totalMsg := msgTransportHeaderSize + paddedLen + 16
	amz := &p.dev.amnezia
	padPrefix := amz.paddingFor(msgTypeTransport)
	buf := pool.GetBuffer(padPrefix + totalMsg)
	defer pool.PutBuffer(buf)

	if padPrefix > 0 {
		_, _ = rand.Read(buf[:padPrefix])
	}
	msg := buf[padPrefix : padPrefix+totalMsg]
	binary.LittleEndian.PutUint32(msg[0:4], amz.pickHeader(msgTypeTransport))
	if !amz.IsEnabled() {
		copy(msg[1:4], p.reserved[:])
	}
	binary.LittleEndian.PutUint32(msg[4:8], kp.remoteIndex)
	binary.LittleEndian.PutUint64(msg[8:16], nonce)

	var nonceBytes [12]byte
	binary.LittleEndian.PutUint64(nonceBytes[4:12], nonce)

	pt := msg[msgTransportHeaderSize : msgTransportHeaderSize+paddedLen]
	if len(plaintext) > 0 {
		copy(pt, plaintext)
	}
	if paddedLen > len(plaintext) {
		clear(pt[len(plaintext):])
	}
	kp.send.Seal(msg[msgTransportHeaderSize:msgTransportHeaderSize], nonceBytes[:], pt, nil)

	if err := p.dev.sendUDP(buf[:padPrefix+totalMsg], ep); err != nil {
		return err
	}
	p.lastSentData.Store(now.UnixNano())
	p.resetPersistentKeepalive()
	return nil
}

func (p *Peer) resetPersistentKeepalive() {
	if p.persistentKeepalive <= 0 {
		return
	}
	p.timerMu.Lock()
	if !p.stopped {
		if p.persistentKATimer == nil {
			p.persistentKATimer = time.AfterFunc(p.persistentKeepalive, p.onPersistentKeepalive)
		} else {
			p.persistentKATimer.Reset(p.persistentKeepalive)
		}
	}
	p.timerMu.Unlock()
}

func (p *Peer) schedulePassiveKeepalive() {
	p.timerMu.Lock()
	if !p.stopped {
		if p.keepaliveTimer == nil {
			p.keepaliveTimer = time.AfterFunc(keepaliveTimeout, p.onPassiveKeepalive)
		} else {
			p.keepaliveTimer.Reset(keepaliveTimeout)
		}
	}
	p.timerMu.Unlock()
}

func (p *Peer) onPassiveKeepalive() {
	if p.dev.closed.Load() {
		return
	}
	lastSent := p.lastSentData.Load()
	lastRecv := p.lastRecvData.Load()
	if lastRecv > lastSent {
		p.sendKeepalive()
	}
}

func (p *Peer) onPersistentKeepalive() {
	if p.dev.closed.Load() {
		return
	}
	kp := p.currentKeypair()
	if !p.keypairUsableForSend(kp, time.Now()) {
		p.sendHandshakeInitiation(false)
		p.resetPersistentKeepalive()
		return
	}
	p.sendKeepalive()
	p.resetPersistentKeepalive()
}

func jitteredRekeyTimeout() time.Duration {
	var extra time.Duration
	if n, err := rand.Int(rand.Reader, big.NewInt(rekeyTimeoutJitterMaxMs)); err == nil {
		extra = time.Duration(n.Int64()) * time.Millisecond
	}
	return rekeyTimeout + extra
}

func (p *Peer) scheduleHandshakeRetryLocked() {
	if p.stopped {
		return
	}
	d := jitteredRekeyTimeout()
	if p.handshakeTimer == nil {
		p.handshakeTimer = time.AfterFunc(d, p.onHandshakeTimeout)
	} else {
		p.handshakeTimer.Reset(d)
	}
}

func (p *Peer) stopHandshakeRetry() {
	p.timerMu.Lock()
	p.handshakeAttempts = 0
	p.handshakeGen++
	if p.handshakeTimer != nil {
		p.handshakeTimer.Stop()
	}
	p.timerMu.Unlock()
}

func (p *Peer) onHandshakeTimeout() {
	p.timerMu.Lock()
	if p.stopped {
		p.timerMu.Unlock()
		return
	}
	p.handshakeAttempts++
	if p.handshakeAttempts >= maxTimerHandshakes {
		p.handshakeAttempts = 0
		p.timerMu.Unlock()
		return
	}
	gen := p.handshakeGen
	p.timerMu.Unlock()

	p.sendHandshakeInitiationGen(true, gen)
}

func (p *Peer) sendHandshakeInitiation(isRetry bool) {
	p.timerMu.Lock()
	gen := p.handshakeGen
	p.timerMu.Unlock()
	p.sendHandshakeInitiationGen(isRetry, gen)
}

func (p *Peer) sendHandshakeInitiationGen(isRetry bool, expectedGen uint64) {
	if p.dev.ctx.Err() != nil {
		return
	}
	now := time.Now()
	if !isRetry {
		last := p.sentLastHandshake.Load()
		if last != 0 && now.Sub(time.Unix(0, last)) < rekeyTimeout {
			return
		}
	}
	ep, err := p.resolveEndpoint(p.dev.ctx, isRetry)
	if err != nil || !ep.IsValid() {
		return
	}
	if isRetry {
		p.timerMu.Lock()
		stale := p.stopped || p.handshakeGen != expectedGen
		p.timerMu.Unlock()
		if stale {
			return
		}
	}

	raw, err := p.dev.createInitiation(p)
	if err != nil {
		return
	}
	p.sentLastHandshake.Store(now.UnixNano())
	p.needNewHandshake.Store(false)

	amz := &p.dev.amnezia
	if amz.IsEnabled() {
		_ = amz.SendPreHandshake(func(pkt []byte) error {
			return p.dev.sendUDP(pkt, ep)
		})
	}
	wire := amz.wrapOutgoing(msgTypeInitiation, raw)
	if !amz.IsEnabled() {
		// Write Cloudflare WARP reserved bytes ONLY after MAC1/MAC2 were computed with [1:4]==0.
		copy(wire[1:4], p.reserved[:])
	}
	_ = p.dev.sendUDP(wire, ep)

	p.timerMu.Lock()
	if !p.stopped && (!isRetry || p.handshakeGen == expectedGen) {
		p.scheduleHandshakeRetryLocked()
	}
	p.timerMu.Unlock()
}

// beginSymmetricSessionLocked derives symmetric keys and rotates keypairs while
// caller holds p.hs.mu so no concurrent initiation can clobber handshake state.
func (p *Peer) beginSymmetricSessionLocked() (*keypair, bool, time.Time, []*keypair, error) {
	var (
		isInitiator bool
		sendKey     Key
		recvKey     Key
	)
	switch p.hs.state {
	case hsRespConsumed:
		kdf2((*[32]byte)(&sendKey), (*[32]byte)(&recvKey), p.hs.chainKey[:], nil)
		isInitiator = true
	case hsRespCreated:
		kdf2((*[32]byte)(&recvKey), (*[32]byte)(&sendKey), p.hs.chainKey[:], nil)
		isInitiator = false
	default:
		return nil, false, time.Time{}, nil, ErrInvalidKey
	}
	localIdx := p.hs.localIndex
	remoteIdx := p.hs.remoteIndex
	startedAt := p.hs.startedAt
	p.hs.clearLocked()

	sendAEAD, _ := chacha20poly1305.New(sendKey[:])
	recvAEAD, _ := chacha20poly1305.New(recvKey[:])
	zeroBytes(sendKey[:])
	zeroBytes(recvKey[:])

	kp := &keypair{
		send:        sendAEAD,
		receive:     recvAEAD,
		created:     time.Now(),
		isInitiator: isInitiator,
		localIndex:  localIdx,
		remoteIndex: remoteIdx,
		peer:        p,
	}
	p.dev.indexTable.swapForKeypair(localIdx, kp)

	var toDelete []*keypair
	p.kpMu.Lock()
	if isInitiator {
		if n := p.next.Swap(nil); n != nil {
			toDelete = append(toDelete, p.previous, p.current)
			p.previous = n
		} else {
			toDelete = append(toDelete, p.previous)
			p.previous = p.current
		}
		p.current = kp
	} else {
		oldNext := p.next.Swap(kp)
		toDelete = append(toDelete, oldNext, p.previous)
		p.previous = nil
	}
	p.kpMu.Unlock()
	return kp, isInitiator, startedAt, toDelete, nil
}

func (p *Peer) finishSymmetricSession(kp *keypair, isInitiator bool, startedAt time.Time, toDelete []*keypair) {
	for _, old := range toDelete {
		if old != nil {
			p.dev.indexTable.delete(old.localIndex)
		}
	}

	if isInitiator {
		p.stopHandshakeRetry()
		if !startedAt.IsZero() {
			p.dev.reportHandshake(p.endpointRaw, time.Since(startedAt))
		}
		// Schedule automatic rekey slightly after RekeyAfterTime.
		p.timerMu.Lock()
		if !p.stopped {
			if p.rekeyTimer == nil {
				p.rekeyTimer = time.AfterFunc(rekeyAfterTime, func() {
					if p.dev.closed.Load() {
						return
					}
					p.needNewHandshake.Store(true)
					if p.persistentKeepalive > 0 {
						p.sendHandshakeInitiation(false)
					}
				})
			} else {
				p.rekeyTimer.Reset(rekeyAfterTime)
			}
		}
		p.timerMu.Unlock()
	}
}

func (p *Peer) promoteNextKeypair(kp *keypair) {
	if p.next.Load() != kp {
		return
	}
	p.kpMu.Lock()
	if p.next.Load() != kp {
		p.kpMu.Unlock()
		return
	}
	old := p.previous
	p.previous = p.current
	p.current = kp
	p.next.Store(nil)
	p.kpMu.Unlock()
	if old != nil {
		p.dev.indexTable.delete(old.localIndex)
	}
}
