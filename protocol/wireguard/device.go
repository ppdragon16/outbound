package wireguard

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/protocol/wireguard/netstack"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

const defaultRefreshInterval = 5 * time.Minute

// PeerConfig defines one WireGuard peer.
type PeerConfig struct {
	Endpoint            string
	PublicKey           Key
	PresharedKey        Key
	AllowedIPs          []netip.Prefix
	PersistentKeepalive time.Duration
	Reserved            [3]byte
}

// Config configures a userspace WireGuard Device.
type Config struct {
	PrivateKey      Key
	LocalAddresses  []netip.Prefix
	MTU             int
	Peers           []PeerConfig
	DNSServers      []netip.AddrPort
	RefreshInterval time.Duration
	Amnezia         AmneziaConfig
}

// Device owns the WireGuard Noise state machine, UDP transport socket (via
// parentDialer), dynamic endpoint resolution, and userspace netstack.
type Device struct {
	ctx    context.Context
	cancel context.CancelFunc

	privateKey      Key
	publicKey       Key
	amnezia         AmneziaConfig
	refreshInterval time.Duration
	parentDialer    netproxy.Dialer
	dialTarget      string

	stack      *netstack.Stack
	dns        *tunnelDNS
	allowedIPs *AllowedIPs
	indexTable *indexTable
	cookies    cookieChecker
	clock      tai64nClock

	peers      []*Peer
	peersByPub map[Key]*Peer

	udpMu       sync.Mutex
	udpConn     net.PacketConn
	udpConnFast atomic.Pointer[cachedUDPConn]
	recvLoopWG  sync.WaitGroup
	started     atomic.Bool
	closed      atomic.Bool

	// Under-load cookie challenge tracking (primarily server/responder path).
	underLoadUntil atomic.Int64
}

type addrPortWriter interface {
	WriteToAddrPort(b []byte, addr netip.AddrPort) (int, error)
}

type cachedUDPConn struct {
	pc net.PacketConn
	w  addrPortWriter
}

// NewDevice validates cfg and builds a stopped Device ready for Start().
func NewDevice(cfg Config, parentDialer netproxy.Dialer) (*Device, error) {
	if cfg.PrivateKey.IsZero() {
		return nil, errors.New("wireguard: missing private key")
	}
	if len(cfg.LocalAddresses) == 0 {
		return nil, errors.New("wireguard: at least one local address is required")
	}
	if len(cfg.Peers) == 0 {
		return nil, errors.New("wireguard: at least one peer is required")
	}
	amz := cfg.Amnezia
	amz.counter = nil // allocate a fresh per-device CPS counter in Validate
	if err := amz.Validate(); err != nil {
		return nil, err
	}
	if parentDialer == nil {
		parentDialer = direct.Direct
	}
	refresh := cfg.RefreshInterval
	if refresh <= 0 {
		refresh = defaultRefreshInterval
	}

	ctx, cancel := context.WithCancel(context.Background())
	d := &Device{
		ctx:             ctx,
		cancel:          cancel,
		privateKey:      cfg.PrivateKey,
		publicKey:       PublicKey(cfg.PrivateKey),
		amnezia:         amz,
		refreshInterval: refresh,
		parentDialer:    parentDialer,
		allowedIPs:      NewAllowedIPs(),
		indexTable:      newIndexTable(),
		peersByPub:      make(map[Key]*Peer, len(cfg.Peers)),
		dns:             newTunnelDNS(cfg.DNSServers),
	}
	d.cookies.init(d.publicKey)

	st, err := netstack.NewStack(netstack.StackConfig{
		LocalAddresses: cfg.LocalAddresses,
		MTU:            cfg.MTU,
		SendPacket:     d.routeOutboundIP,
	})
	if err != nil {
		cancel()
		return nil, err
	}
	d.stack = st

	for i, pcfg := range cfg.Peers {
		if pcfg.PublicKey.IsZero() {
			_ = st.Close()
			cancel()
			return nil, fmt.Errorf("wireguard: peer %d missing public key", i)
		}
		if pcfg.PublicKey == d.publicKey {
			_ = st.Close()
			cancel()
			return nil, fmt.Errorf("wireguard: peer %d public key matches device public key", i)
		}
		if _, dup := d.peersByPub[pcfg.PublicKey]; dup {
			_ = st.Close()
			cancel()
			return nil, fmt.Errorf("wireguard: duplicate peer public key at index %d", i)
		}
		if pcfg.Reserved != ([3]byte{}) && !d.amnezia.usesStandardHeaders() {
			_ = st.Close()
			cancel()
			return nil, fmt.Errorf("wireguard: peer %d reserved bytes require standard H1..H4 headers", i)
		}
		if d.dialTarget == "" && pcfg.Endpoint != "" {
			d.dialTarget = pcfg.Endpoint
		}
		if len(pcfg.AllowedIPs) == 0 {
			// Default to full-tunnel routing for configured local families.
			if st.LocalIPv4().IsValid() {
				pcfg.AllowedIPs = append(pcfg.AllowedIPs, netip.MustParsePrefix("0.0.0.0/0"))
			}
			if st.LocalIPv6().IsValid() {
				pcfg.AllowedIPs = append(pcfg.AllowedIPs, netip.MustParsePrefix("::/0"))
			}
		}
		p, err := newPeer(d, pcfg)
		if err != nil {
			_ = st.Close()
			cancel()
			return nil, fmt.Errorf("wireguard: peer %d: %w", i, err)
		}
		d.peers = append(d.peers, p)
		d.peersByPub[p.publicKey] = p
		for _, prefix := range pcfg.AllowedIPs {
			d.allowedIPs.Insert(prefix, p)
		}
	}
	return d, nil
}

// Stack exposes the underlying userspace IP/UDP/TCP stack.
func (d *Device) Stack() *netstack.Stack { return d.stack }

// Start opens the parent UDP socket and starts peer timers.
// It uses a detached lifecycle context (d.ctx) so cancelling the first caller's
// dial context never closes the shared tunnel socket on chained parent dialers.
func (d *Device) Start(ctx context.Context) error {
	if d.closed.Load() {
		return net.ErrClosed
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if d.udpConnFast.Load() == nil {
		errCh := make(chan error, 1)
		go func() {
			_, err := d.ensureUDPConn(d.ctx)
			errCh <- err
		}()
		select {
		case err := <-errCh:
			if err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if d.started.CompareAndSwap(false, true) {
		for _, p := range d.peers {
			p.startTimers()
		}
	}
	return nil
}

// Close shuts down the Device, all peer timers, the UDP transport, and netstack.
func (d *Device) Close() error {
	if !d.closed.CompareAndSwap(false, true) {
		return nil
	}
	d.cancel()
	for _, p := range d.peers {
		p.stopTimers()
	}
	d.udpMu.Lock()
	conn := d.udpConn
	d.udpConn = nil
	d.udpConnFast.Store(nil)
	d.udpMu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	d.recvLoopWG.Wait()
	err := d.stack.Close()
	for _, p := range d.peers {
		p.drainTxQueue()
		// Wait for any in-flight handshake initiation to exit before zeroizing secrets.
		p.initMu.Lock()
		p.initMu.Unlock()
		p.hs.mu.Lock()
		d.indexTable.delete(p.hs.localIndex)
		p.hs.clearLocked()
		zeroBytes(p.hs.presharedKey[:])
		zeroBytes(p.hs.precomputedStaticStatic[:])
		p.hs.mu.Unlock()
		zeroBytes(p.presharedKey[:])
		p.cookies.mu.Lock()
		zeroBytes(p.cookies.encKey[:])
		zeroBytes(p.cookies.mac1Key[:])
		zeroBytes(p.cookies.cookie[:])
		p.cookies.mu.Unlock()
	}
	zeroBytes(d.privateKey[:])
	d.cookies.mu.Lock()
	zeroBytes(d.cookies.secret[:])
	zeroBytes(d.cookies.encKey[:])
	zeroBytes(d.cookies.mac1Key[:])
	d.cookies.mu.Unlock()
	return err
}

func (d *Device) ensureUDPConn(ctx context.Context) (*cachedUDPConn, error) {
	if c := d.udpConnFast.Load(); c != nil && !d.closed.Load() {
		return c, nil
	}
	d.udpMu.Lock()
	if d.closed.Load() {
		d.udpMu.Unlock()
		return nil, net.ErrClosed
	}
	if c := d.udpConnFast.Load(); c != nil {
		d.udpMu.Unlock()
		return c, nil
	}
	pc, err := d.parentDialer.ListenPacket(ctx, d.dialTarget)
	if err != nil {
		d.udpMu.Unlock()
		return nil, err
	}
	cached := &cachedUDPConn{pc: pc}
	if w, ok := pc.(addrPortWriter); ok {
		cached.w = w
	}
	d.udpConn = pc
	d.udpConnFast.Store(cached)
	d.recvLoopWG.Add(1)
	go d.recvLoop(pc)
	d.udpMu.Unlock()
	return cached, nil
}

func isFatalUDPSendErr(err error) bool {
	if errors.Is(err, syscall.EMSGSIZE) || errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false
	}
	return true
}

func (d *Device) sendUDP(pkt []byte, ep netip.AddrPort) error {
	c, err := d.ensureUDPConn(d.ctx)
	if err != nil {
		return err
	}
	if c.w != nil {
		_, err = c.w.WriteToAddrPort(pkt, ep)
	} else {
		_, err = c.pc.WriteTo(pkt, net.UDPAddrFromAddrPort(ep))
	}
	if err != nil && !d.closed.Load() && isFatalUDPSendErr(err) {
		d.udpMu.Lock()
		if d.udpConn == c.pc {
			d.udpConn = nil
			d.udpConnFast.Store(nil)
			_ = c.pc.Close()
		}
		d.udpMu.Unlock()
	}
	return err
}

func (d *Device) recvLoop(pc net.PacketConn) {
	defer d.recvLoopWG.Done()

	buf := make([]byte, 65536)
	type addrPortReader interface {
		ReadFromAddrPort(b []byte) (int, netip.AddrPort, error)
	}
	apr, hasAPR := pc.(addrPortReader)
	for {
		var (
			n    int
			from netip.AddrPort
			err  error
		)
		if hasAPR {
			n, from, err = apr.ReadFromAddrPort(buf)
		} else {
			var addr net.Addr
			n, addr, err = pc.ReadFrom(buf)
			if err == nil {
				if ua, ok := addr.(*net.UDPAddr); ok && ua != nil {
					from = ua.AddrPort()
				}
			}
		}
		if err != nil {
			if !d.closed.Load() && !isFatalUDPSendErr(err) {
				continue
			}
			d.udpMu.Lock()
			if d.udpConn == pc {
				d.udpConn = nil
				d.udpConnFast.Store(nil)
				_ = pc.Close()
			}
			d.udpMu.Unlock()
			return
		}
		if from.IsValid() {
			from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		}
		d.handleIncomingUDP(buf[:n], from)
	}
}

func (d *Device) routeOutboundIP(pkt []byte) error {
	dst, ok := extractDestIP(pkt)
	if !ok {
		return nil
	}
	peer := d.allowedIPs.Lookup(dst)
	if peer == nil {
		return errors.New("wireguard: no peer matches destination " + dst.String())
	}
	return peer.sendIPPacket(pkt)
}

func extractDestIP(pkt []byte) (netip.Addr, bool) {
	if len(pkt) < 20 {
		return netip.Addr{}, false
	}
	switch pkt[0] >> 4 {
	case 4:
		return netip.AddrFrom4([4]byte(pkt[16:20])), true
	case 6:
		if len(pkt) < 40 {
			return netip.Addr{}, false
		}
		return netip.AddrFrom16([16]byte(pkt[24:40])), true
	default:
		return netip.Addr{}, false
	}
}

func extractSrcIP(pkt []byte) (netip.Addr, bool) {
	if len(pkt) < 20 {
		return netip.Addr{}, false
	}
	switch pkt[0] >> 4 {
	case 4:
		return netip.AddrFrom4([4]byte(pkt[12:16])), true
	case 6:
		if len(pkt) < 40 {
			return netip.Addr{}, false
		}
		return netip.AddrFrom16([16]byte(pkt[8:24])), true
	default:
		return netip.Addr{}, false
	}
}

func (d *Device) reportHandshake(addr string, dur time.Duration) {
	protocol.ReportHandshake(addr, dur)
}

func (d *Device) handleIncomingUDP(raw []byte, from netip.AddrPort) {
	msgType, payload, ok := d.amnezia.ClassifyPacket(raw)
	if !ok {
		return
	}
	switch msgType {
	case msgTypeInitiation:
		if !d.handleInitiation(payload, from) && d.amnezia.IsEnabled() {
			if tp, ok := d.amnezia.classifyTransportFallback(raw); ok {
				d.handleTransport(tp, from)
			}
		}
	case msgTypeResponse:
		if !d.handleResponse(payload, from) && d.amnezia.IsEnabled() {
			if tp, ok := d.amnezia.classifyTransportFallback(raw); ok {
				d.handleTransport(tp, from)
			}
		}
	case msgTypeCookieReply:
		if !d.handleCookieReply(payload) && d.amnezia.IsEnabled() {
			if tp, ok := d.amnezia.classifyTransportFallback(raw); ok {
				d.handleTransport(tp, from)
			}
		}
	case msgTypeTransport:
		d.handleTransport(payload, from)
	}
}

func (d *Device) isUnderLoad() bool {
	return time.Now().UnixNano() < d.underLoadUntil.Load()
}

func (d *Device) createInitiation(p *Peer) ([]byte, error) {
	p.hs.mu.Lock()
	defer p.hs.mu.Unlock()

	eph, err := GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	ephPub := PublicKey(eph)

	p.hs.hash = initialHash
	p.hs.chainKey = initialChainKey
	p.hs.localEphemeral = eph
	mixHash(&p.hs.hash, &p.hs.hash, p.hs.remoteStatic[:])

	var msg msgInitiation
	msg.hdr = d.amnezia.pickHeader(msgTypeInitiation)
	msg.ephemeral = ephPub
	mixKey(&p.hs.chainKey, &p.hs.chainKey, msg.ephemeral[:])
	mixHash(&p.hs.hash, &p.hs.hash, msg.ephemeral[:])

	ss, err := SharedSecret(eph, p.hs.remoteStatic)
	if err != nil {
		d.indexTable.delete(p.hs.localIndex)
		p.hs.clearLocked()
		return nil, err
	}
	var key [chacha20poly1305.KeySize]byte
	defer zeroBytes(key[:])
	kdf2(&p.hs.chainKey, &key, p.hs.chainKey[:], ss[:])
	zeroBytes(ss[:])
	aead, _ := chacha20poly1305.New(key[:])
	aead.Seal(msg.static[:0], zeroNonce[:], d.publicKey[:], p.hs.hash[:])
	mixHash(&p.hs.hash, &p.hs.hash, msg.static[:])

	kdf2(&p.hs.chainKey, &key, p.hs.chainKey[:], p.hs.precomputedStaticStatic[:])
	ts := d.clock.next()
	aead, _ = chacha20poly1305.New(key[:])
	aead.Seal(msg.timestamp[:0], zeroNonce[:], ts[:], p.hs.hash[:])
	mixHash(&p.hs.hash, &p.hs.hash, msg.timestamp[:])

	d.indexTable.delete(p.hs.localIndex)
	msg.sender = d.indexTable.newHandshakeIndex(p)
	p.hs.localIndex = msg.sender
	p.hs.startedAt = time.Now()
	p.hs.state = hsInitCreated

	raw := make([]byte, msgInitiationSize)
	msg.marshal(raw)
	p.cookies.addMacs(raw, true)
	return raw, nil
}

func (d *Device) handleInitiation(payload []byte, from netip.AddrPort) bool {
	if !d.cookies.checkMAC1(payload) {
		return false
	}
	var msg msgInitiation
	if err := msg.unmarshal(payload); err != nil {
		return false
	}
	if d.isUnderLoad() {
		srcBytes, _ := from.MarshalBinary()
		if !d.cookies.checkMAC2(payload, srcBytes) {
			hdr := d.amnezia.pickHeader(msgTypeCookieReply)
			if reply, err := d.cookies.createReply(payload, msg.sender, hdr, srcBytes); err == nil {
				raw := make([]byte, msgCookieReplySize)
				reply.marshal(raw)
				wire := d.amnezia.wrapOutgoing(msgTypeCookieReply, raw)
				_ = d.sendUDP(wire, from)
			}
			return true
		}
	}

	var (
		hash     [blake2s.Size]byte
		chainKey [blake2s.Size]byte
		key      [chacha20poly1305.KeySize]byte
	)
	defer func() {
		zeroBytes(hash[:])
		zeroBytes(chainKey[:])
		zeroBytes(key[:])
	}()
	mixHash(&hash, &initialHash, d.publicKey[:])
	mixHash(&hash, &hash, msg.ephemeral[:])
	mixKey(&chainKey, &initialChainKey, msg.ephemeral[:])

	ss, err := SharedSecret(d.privateKey, msg.ephemeral)
	if err != nil {
		return false
	}
	kdf2(&chainKey, &key, chainKey[:], ss[:])
	zeroBytes(ss[:])
	aead, _ := chacha20poly1305.New(key[:])
	var peerPub Key
	if _, err := aead.Open(peerPub[:0], zeroNonce[:], msg.static[:], hash[:]); err != nil {
		return false
	}
	mixHash(&hash, &hash, msg.static[:])

	peer := d.peersByPub[peerPub]
	if peer == nil {
		return false
	}

	kdf2(&chainKey, &key, chainKey[:], peer.hs.precomputedStaticStatic[:])
	aead, _ = chacha20poly1305.New(key[:])
	var ts tai64nStamp
	if _, err := aead.Open(ts[:0], zeroNonce[:], msg.timestamp[:], hash[:]); err != nil {
		return false
	}
	mixHash(&hash, &hash, msg.timestamp[:])

	// Hold peer.hs.mu continuously across state transition, response creation,
	// and symmetric key derivation so no concurrent initiation can clobber state.
	peer.hs.mu.Lock()
	now := time.Now()
	replay := !ts.After(peer.hs.lastTimestamp)
	flood := !peer.hs.lastInitConsumed.IsZero() && now.Sub(peer.hs.lastInitConsumed) < handshakeInitiationRate
	if replay || flood {
		peer.hs.mu.Unlock()
		return true
	}
	peer.hs.lastTimestamp = ts
	peer.hs.lastInitConsumed = now
	peer.hs.hash = hash
	peer.hs.chainKey = chainKey
	peer.hs.remoteIndex = msg.sender
	peer.hs.remoteEphemeral = msg.ephemeral
	peer.hs.state = hsInitConsumed

	rawResp, err := d.createResponseLocked(peer)
	if err != nil {
		d.indexTable.delete(peer.hs.localIndex)
		peer.hs.clearLocked()
		peer.hs.mu.Unlock()
		return true
	}
	kp, isInit, startedAt, toDelete, err := peer.beginSymmetricSessionLocked()
	peer.hs.mu.Unlock()
	if err != nil {
		return true
	}
	peer.finishSymmetricSession(kp, isInit, startedAt, toDelete)

	if from.IsValid() {
		peer.setEndpoint(from)
	}
	wire := d.amnezia.wrapOutgoing(msgTypeResponse, rawResp)
	if d.amnezia.usesStandardHeaders() {
		copy(wire[1:4], peer.reserved[:])
	}
	_ = d.sendUDP(wire, from)
	return true
}

func (d *Device) createResponseLocked(p *Peer) ([]byte, error) {
	if p.hs.state != hsInitConsumed {
		return nil, errors.New("wireguard: invalid handshake state for response")
	}

	eph, err := GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	ephPub := PublicKey(eph)
	p.hs.localEphemeral = eph

	var msg msgResponse
	msg.hdr = d.amnezia.pickHeader(msgTypeResponse)
	msg.receiver = p.hs.remoteIndex
	msg.ephemeral = ephPub

	mixHash(&p.hs.hash, &p.hs.hash, msg.ephemeral[:])
	mixKey(&p.hs.chainKey, &p.hs.chainKey, msg.ephemeral[:])

	ss, err := SharedSecret(eph, p.hs.remoteEphemeral)
	if err != nil {
		return nil, err
	}
	mixKey(&p.hs.chainKey, &p.hs.chainKey, ss[:])
	zeroBytes(ss[:])

	ss, err = SharedSecret(eph, p.hs.remoteStatic)
	if err != nil {
		return nil, err
	}
	mixKey(&p.hs.chainKey, &p.hs.chainKey, ss[:])
	zeroBytes(ss[:])

	var tau [blake2s.Size]byte
	var key [chacha20poly1305.KeySize]byte
	defer zeroBytes(key[:])
	kdf3(&p.hs.chainKey, &tau, &key, p.hs.chainKey[:], p.hs.presharedKey[:])
	mixHash(&p.hs.hash, &p.hs.hash, tau[:])

	aead, _ := chacha20poly1305.New(key[:])
	aead.Seal(msg.empty[:0], zeroNonce[:], nil, p.hs.hash[:])
	mixHash(&p.hs.hash, &p.hs.hash, msg.empty[:])

	d.indexTable.delete(p.hs.localIndex)
	msg.sender = d.indexTable.newHandshakeIndex(p)
	p.hs.localIndex = msg.sender
	p.hs.state = hsRespCreated

	raw := make([]byte, msgResponseSize)
	msg.marshal(raw)
	p.cookies.addMacs(raw, false)
	return raw, nil
}

func (d *Device) handleResponse(payload []byte, from netip.AddrPort) bool {
	if !d.cookies.checkMAC1(payload) {
		return false
	}
	var msg msgResponse
	if err := msg.unmarshal(payload); err != nil {
		return false
	}
	entry, ok := d.indexTable.lookup(msg.receiver)
	if !ok || !entry.handshake || entry.peer == nil {
		return false
	}
	p := entry.peer

	p.hs.mu.Lock()
	if p.hs.state != hsInitCreated || p.hs.localIndex != msg.receiver {
		p.hs.mu.Unlock()
		return false
	}
	hash := p.hs.hash
	chainKey := p.hs.chainKey
	localEph := p.hs.localEphemeral
	psk := p.hs.presharedKey
	p.hs.mu.Unlock()

	mixHash(&hash, &hash, msg.ephemeral[:])
	mixKey(&chainKey, &chainKey, msg.ephemeral[:])

	ss, err := SharedSecret(localEph, msg.ephemeral)
	if err != nil {
		return false
	}
	mixKey(&chainKey, &chainKey, ss[:])
	zeroBytes(ss[:])

	ss, err = SharedSecret(d.privateKey, msg.ephemeral)
	if err != nil {
		return false
	}
	mixKey(&chainKey, &chainKey, ss[:])
	zeroBytes(ss[:])

	var tau [blake2s.Size]byte
	var key [chacha20poly1305.KeySize]byte
	kdf3(&chainKey, &tau, &key, chainKey[:], psk[:])
	mixHash(&hash, &hash, tau[:])

	aead, _ := chacha20poly1305.New(key[:])
	zeroBytes(key[:])
	if _, err := aead.Open(nil, zeroNonce[:], msg.empty[:], hash[:]); err != nil {
		return false
	}
	mixHash(&hash, &hash, msg.empty[:])

	p.hs.mu.Lock()
	if p.hs.state != hsInitCreated || p.hs.localIndex != msg.receiver {
		p.hs.mu.Unlock()
		return false
	}
	p.hs.hash = hash
	p.hs.chainKey = chainKey
	p.hs.remoteIndex = msg.sender
	p.hs.state = hsRespConsumed
	kp, isInit, startedAt, toDelete, err := p.beginSymmetricSessionLocked()
	p.hs.mu.Unlock()

	zeroBytes(hash[:])
	zeroBytes(chainKey[:])
	if err != nil {
		return true
	}
	p.finishSymmetricSession(kp, isInit, startedAt, toDelete)

	if from.IsValid() {
		p.setEndpoint(from)
	}
	// Send queued packets immediately; if none were queued, emit a keepalive so
	// the responder promotes next -> current keypair right away.
	p.txMu.Lock()
	hasQueued := len(p.txQueue) > 0
	p.txMu.Unlock()
	if hasQueued {
		p.flushQueuedPackets()
	} else {
		p.sendKeepalive()
	}
	return true
}

func (d *Device) handleCookieReply(payload []byte) bool {
	var msg msgCookieReply
	if err := msg.unmarshal(payload); err != nil {
		return false
	}
	entry, ok := d.indexTable.lookup(msg.receiver)
	if !ok || entry.peer == nil {
		return false
	}
	return entry.peer.cookies.consumeReply(&msg)
}

func (d *Device) handleTransport(payload []byte, from netip.AddrPort) {
	if len(payload) < msgTransportMinSize {
		return
	}
	receiver := binary.LittleEndian.Uint32(payload[4:8])
	counter := binary.LittleEndian.Uint64(payload[8:16])
	entry, ok := d.indexTable.lookup(receiver)
	if !ok || entry.kp == nil || entry.peer == nil {
		return
	}
	kp := entry.kp
	p := entry.peer
	if time.Since(kp.created) >= rejectAfterTime {
		return
	}

	var nonceBytes [12]byte
	binary.LittleEndian.PutUint64(nonceBytes[4:12], counter)
	ciphertext := payload[msgTransportHeaderSize:]
	outBuf := pool.GetBuffer(len(ciphertext))
	defer pool.PutBuffer(outBuf)

	plaintext, err := kp.receive.Open(outBuf[:0], nonceBytes[:], ciphertext, nil)
	if err != nil {
		return
	}
	// RFC 6479: validate counter ONLY after AEAD authentication succeeds.
	kp.replayMu.Lock()
	valid := kp.replay.validate(counter, rejectAfterMessages)
	kp.replayMu.Unlock()
	if !valid {
		return
	}

	p.promoteNextKeypair(kp)
	if from.IsValid() {
		p.setEndpoint(from)
	}
	now := time.Now()
	p.lastRecvData.Store(now.UnixNano())
	p.dpdPending.Store(false)
	// Receive-side rekey check (WireGuard §6.2): keep long-lived sessions fresh
	// without blocking recvLoop behind an in-flight retry or DNS lookup.
	if kpAge := now.Sub(kp.created); (kp.isInitiator && kpAge >= rekeyAfterTime) ||
		(!kp.isInitiator && kpAge >= rejectAfterTime-keepaliveTimeout-rekeyTimeout) {
		p.needNewHandshake.Store(true)
		if last := p.sentLastHandshake.Load(); last == 0 || now.Sub(time.Unix(0, last)) >= rekeyTimeout {
			if p.rekeyInFlight.CompareAndSwap(false, true) {
				go func() {
					defer p.rekeyInFlight.Store(false)
					p.sendHandshakeInitiation(false)
				}()
			}
		}
	}

	if len(plaintext) == 0 {
		// Keepalive message.
		return
	}
	p.schedulePassiveKeepalive()

	ipLen := netstack.IPPacketLength(plaintext)
	if ipLen == 0 {
		return
	}
	ipPkt := plaintext[:ipLen]
	srcIP, ok := extractSrcIP(ipPkt)
	if !ok {
		return
	}
	// Reverse-path check: source IP must route back to the sending peer.
	if d.allowedIPs.Lookup(srcIP) != p {
		return
	}
	d.stack.DeliverPacket(ipPkt)
}
