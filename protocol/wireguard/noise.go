package wireguard

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/poly1305"
)

const (
	noiseConstruction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	wgIdentifier      = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	wgLabelMAC1       = "mac1----"
	wgLabelCookie     = "cookie--"

	msgTypeInitiation  uint8 = 1
	msgTypeResponse    uint8 = 2
	msgTypeCookieReply uint8 = 3
	msgTypeTransport   uint8 = 4

	msgInitiationSize      = 148
	msgResponseSize        = 92
	msgCookieReplySize     = 64
	msgTransportHeaderSize = 16
	msgTransportMinSize    = msgTransportHeaderSize + poly1305.TagSize // 32

	rekeyAfterMessages      uint64 = 1 << 60
	rejectAfterMessages     uint64 = (1 << 64) - (1 << 13) - 1
	rekeyAfterTime                 = 120 * time.Second
	rekeyAttemptTime               = 90 * time.Second
	rekeyTimeout                   = 5 * time.Second
	maxTimerHandshakes             = int(rekeyAttemptTime / rekeyTimeout) // 18
	rekeyTimeoutJitterMaxMs        = 334
	rejectAfterTime                = 180 * time.Second
	keepaliveTimeout               = 10 * time.Second
	cookieRefreshTime              = 120 * time.Second
	handshakeInitiationRate        = 20 * time.Millisecond
	paddingMultiple                = 16
	underLoadAfterTime             = 1 * time.Second
)

var (
	initialChainKey [blake2s.Size]byte
	initialHash     [blake2s.Size]byte
	zeroNonce       [chacha20poly1305.NonceSize]byte
)

func init() {
	initialChainKey = blake2s.Sum256([]byte(noiseConstruction))
	mixHash(&initialHash, &initialChainKey, []byte(wgIdentifier))
}

func newBlake2s() hash.Hash {
	h, _ := blake2s.New256(nil)
	return h
}

func hmac1(sum *[blake2s.Size]byte, key, in0 []byte) {
	mac := hmac.New(newBlake2s, key)
	mac.Write(in0)
	mac.Sum(sum[:0])
}

func hmac2(sum *[blake2s.Size]byte, key, in0, in1 []byte) {
	mac := hmac.New(newBlake2s, key)
	mac.Write(in0)
	mac.Write(in1)
	mac.Sum(sum[:0])
}

func kdf1(t0 *[blake2s.Size]byte, key, input []byte) {
	hmac1(t0, key, input)
	hmac1(t0, t0[:], []byte{0x1})
}

func kdf2(t0, t1 *[blake2s.Size]byte, key, input []byte) {
	var prk [blake2s.Size]byte
	hmac1(&prk, key, input)
	hmac1(t0, prk[:], []byte{0x1})
	hmac2(t1, prk[:], t0[:], []byte{0x2})
	zeroBytes(prk[:])
}

func kdf3(t0, t1, t2 *[blake2s.Size]byte, key, input []byte) {
	var prk [blake2s.Size]byte
	hmac1(&prk, key, input)
	hmac1(t0, prk[:], []byte{0x1})
	hmac2(t1, prk[:], t0[:], []byte{0x2})
	hmac2(t2, prk[:], t1[:], []byte{0x3})
	zeroBytes(prk[:])
}

func mixHash(dst, h *[blake2s.Size]byte, data []byte) {
	hsh := newBlake2s()
	hsh.Write(h[:])
	hsh.Write(data)
	hsh.Sum(dst[:0])
}

func mixKey(dst, c *[blake2s.Size]byte, data []byte) {
	kdf1(dst, c[:], data)
}

func keyFromLabel(label string, pub Key) [blake2s.Size]byte {
	hsh := newBlake2s()
	hsh.Write([]byte(label))
	hsh.Write(pub[:])
	var out [blake2s.Size]byte
	hsh.Sum(out[:0])
	return out
}

type msgInitiation struct {
	hdr       uint32
	sender    uint32
	ephemeral Key
	static    [KeySize + poly1305.TagSize]byte
	timestamp [tai64nSize + poly1305.TagSize]byte
	mac1      [blake2s.Size128]byte
	mac2      [blake2s.Size128]byte
}

func (m *msgInitiation) marshal(b []byte) {
	binary.LittleEndian.PutUint32(b[0:4], m.hdr)
	binary.LittleEndian.PutUint32(b[4:8], m.sender)
	copy(b[8:40], m.ephemeral[:])
	copy(b[40:88], m.static[:])
	copy(b[88:116], m.timestamp[:])
	copy(b[116:132], m.mac1[:])
	copy(b[132:148], m.mac2[:])
}

func (m *msgInitiation) unmarshal(b []byte) error {
	if len(b) != msgInitiationSize {
		return errors.New("wireguard: invalid initiation length")
	}
	m.hdr = binary.LittleEndian.Uint32(b[0:4])
	m.sender = binary.LittleEndian.Uint32(b[4:8])
	copy(m.ephemeral[:], b[8:40])
	copy(m.static[:], b[40:88])
	copy(m.timestamp[:], b[88:116])
	copy(m.mac1[:], b[116:132])
	copy(m.mac2[:], b[132:148])
	return nil
}

type msgResponse struct {
	hdr       uint32
	sender    uint32
	receiver  uint32
	ephemeral Key
	empty     [poly1305.TagSize]byte
	mac1      [blake2s.Size128]byte
	mac2      [blake2s.Size128]byte
}

func (m *msgResponse) marshal(b []byte) {
	binary.LittleEndian.PutUint32(b[0:4], m.hdr)
	binary.LittleEndian.PutUint32(b[4:8], m.sender)
	binary.LittleEndian.PutUint32(b[8:12], m.receiver)
	copy(b[12:44], m.ephemeral[:])
	copy(b[44:60], m.empty[:])
	copy(b[60:76], m.mac1[:])
	copy(b[76:92], m.mac2[:])
}

func (m *msgResponse) unmarshal(b []byte) error {
	if len(b) != msgResponseSize {
		return errors.New("wireguard: invalid response length")
	}
	m.hdr = binary.LittleEndian.Uint32(b[0:4])
	m.sender = binary.LittleEndian.Uint32(b[4:8])
	m.receiver = binary.LittleEndian.Uint32(b[8:12])
	copy(m.ephemeral[:], b[12:44])
	copy(m.empty[:], b[44:60])
	copy(m.mac1[:], b[60:76])
	copy(m.mac2[:], b[76:92])
	return nil
}

type msgCookieReply struct {
	hdr      uint32
	receiver uint32
	nonce    [chacha20poly1305.NonceSizeX]byte
	cookie   [blake2s.Size128 + poly1305.TagSize]byte
}

func (m *msgCookieReply) marshal(b []byte) {
	binary.LittleEndian.PutUint32(b[0:4], m.hdr)
	binary.LittleEndian.PutUint32(b[4:8], m.receiver)
	copy(b[8:32], m.nonce[:])
	copy(b[32:64], m.cookie[:])
}

func (m *msgCookieReply) unmarshal(b []byte) error {
	if len(b) != msgCookieReplySize {
		return errors.New("wireguard: invalid cookie reply length")
	}
	m.hdr = binary.LittleEndian.Uint32(b[0:4])
	m.receiver = binary.LittleEndian.Uint32(b[4:8])
	copy(m.nonce[:], b[8:32])
	copy(m.cookie[:], b[32:64])
	return nil
}

type cookieGenerator struct {
	mu          sync.Mutex
	mac1Key     [blake2s.Size]byte
	encKey      [chacha20poly1305.KeySize]byte
	cookie      [blake2s.Size128]byte
	cookieSet   time.Time
	hasLastMAC1 bool
	lastMAC1    [blake2s.Size128]byte
}

func (cg *cookieGenerator) init(remotePub Key) {
	cg.mu.Lock()
	defer cg.mu.Unlock()
	cg.mac1Key = keyFromLabel(wgLabelMAC1, remotePub)
	cg.encKey = keyFromLabel(wgLabelCookie, remotePub)
	cg.cookieSet = time.Time{}
	cg.hasLastMAC1 = false
}

func (cg *cookieGenerator) addMacs(msg []byte, recordLast bool) {
	size := len(msg)
	smac2 := size - blake2s.Size128
	smac1 := smac2 - blake2s.Size128
	mac1 := msg[smac1:smac2]
	mac2 := msg[smac2:]

	cg.mu.Lock()
	defer cg.mu.Unlock()
	m1, _ := blake2s.New128(cg.mac1Key[:])
	m1.Write(msg[:smac1])
	m1.Sum(mac1[:0])
	if recordLast {
		copy(cg.lastMAC1[:], mac1)
		cg.hasLastMAC1 = true
	}

	if cg.cookieSet.IsZero() || time.Since(cg.cookieSet) > cookieRefreshTime {
		clear(mac2)
		return
	}
	m2, _ := blake2s.New128(cg.cookie[:])
	m2.Write(msg[:smac2])
	m2.Sum(mac2[:0])
}

func (cg *cookieGenerator) consumeReply(reply *msgCookieReply) bool {
	cg.mu.Lock()
	defer cg.mu.Unlock()
	if !cg.hasLastMAC1 {
		return false
	}
	xcp, _ := chacha20poly1305.NewX(cg.encKey[:])
	var cookie [blake2s.Size128]byte
	if _, err := xcp.Open(cookie[:0], reply.nonce[:], reply.cookie[:], cg.lastMAC1[:]); err != nil {
		return false
	}
	cg.cookie = cookie
	cg.cookieSet = time.Now()
	return true
}

type cookieChecker struct {
	mu        sync.RWMutex
	mac1Key   [blake2s.Size]byte
	encKey    [chacha20poly1305.KeySize]byte
	secret    [blake2s.Size]byte
	secretSet time.Time
}

func (cc *cookieChecker) init(localPub Key) {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	cc.mac1Key = keyFromLabel(wgLabelMAC1, localPub)
	cc.encKey = keyFromLabel(wgLabelCookie, localPub)
	cc.secretSet = time.Time{}
}

func (cc *cookieChecker) checkMAC1(msg []byte) bool {
	if len(msg) < blake2s.Size128*2 {
		return false
	}
	cc.mu.RLock()
	mac1Key := cc.mac1Key
	cc.mu.RUnlock()

	smac2 := len(msg) - blake2s.Size128
	smac1 := smac2 - blake2s.Size128
	var sum [blake2s.Size128]byte
	m, _ := blake2s.New128(mac1Key[:])
	m.Write(msg[:smac1])
	m.Sum(sum[:0])
	return subtle.ConstantTimeCompare(sum[:], msg[smac1:smac2]) == 1
}

func (cc *cookieChecker) checkMAC2(msg, src []byte) bool {
	if len(msg) < blake2s.Size128*2 {
		return false
	}
	cc.mu.RLock()
	secret := cc.secret
	secretSet := cc.secretSet
	cc.mu.RUnlock()
	if secretSet.IsZero() || time.Since(secretSet) > cookieRefreshTime {
		return false
	}
	var cookie [blake2s.Size128]byte
	cm, _ := blake2s.New128(secret[:])
	cm.Write(src)
	cm.Sum(cookie[:0])

	smac2 := len(msg) - blake2s.Size128
	var sum [blake2s.Size128]byte
	m, _ := blake2s.New128(cookie[:])
	m.Write(msg[:smac2])
	m.Sum(sum[:0])
	return subtle.ConstantTimeCompare(sum[:], msg[smac2:]) == 1
}

func (cc *cookieChecker) createReply(msg []byte, receiver uint32, hdr uint32, src []byte) (*msgCookieReply, error) {
	cc.mu.Lock()
	if cc.secretSet.IsZero() || time.Since(cc.secretSet) > cookieRefreshTime {
		if _, err := rand.Read(cc.secret[:]); err != nil {
			cc.mu.Unlock()
			return nil, err
		}
		cc.secretSet = time.Now()
	}
	secret := cc.secret
	encKey := cc.encKey
	cc.mu.Unlock()

	var cookie [blake2s.Size128]byte
	cm, _ := blake2s.New128(secret[:])
	cm.Write(src)
	cm.Sum(cookie[:0])

	smac2 := len(msg) - blake2s.Size128
	smac1 := smac2 - blake2s.Size128
	reply := &msgCookieReply{
		hdr:      hdr,
		receiver: receiver,
	}
	if _, err := rand.Read(reply.nonce[:]); err != nil {
		return nil, err
	}
	xcp, _ := chacha20poly1305.NewX(encKey[:])
	xcp.Seal(reply.cookie[:0], reply.nonce[:], cookie[:], msg[smac1:smac2])
	return reply, nil
}

type handshakeState uint8

const (
	hsZeroed handshakeState = iota
	hsInitCreated
	hsInitConsumed
	hsRespCreated
	hsRespConsumed
)

type handshake struct {
	mu                      sync.Mutex
	state                   handshakeState
	hash                    [blake2s.Size]byte
	chainKey                [blake2s.Size]byte
	presharedKey            Key
	localEphemeral          Key
	remoteEphemeral         Key
	localIndex              uint32
	remoteIndex             uint32
	remoteStatic            Key
	precomputedStaticStatic Key
	lastTimestamp           tai64nStamp
	lastInitConsumed        time.Time
	lastSentHandshake       time.Time
	startedAt               time.Time
}

func (h *handshake) clearLocked() {
	zeroBytes(h.localEphemeral[:])
	zeroBytes(h.remoteEphemeral[:])
	zeroBytes(h.chainKey[:])
	zeroBytes(h.hash[:])
	h.localIndex = 0
	h.state = hsZeroed
}

type keypair struct {
	send        cipher.AEAD
	receive     cipher.AEAD
	sendNonce   atomic.Uint64
	replayMu    sync.Mutex
	replay      replayFilter
	created     time.Time
	isInitiator bool
	localIndex  uint32
	remoteIndex uint32
	peer        *Peer
}

type indexEntry struct {
	peer      *Peer
	handshake bool
	kp        *keypair
}

type indexTable struct {
	mu      sync.RWMutex
	entries map[uint32]indexEntry
}

func newIndexTable() *indexTable {
	return &indexTable{entries: make(map[uint32]indexEntry)}
}

func randomIndex() uint32 {
	var b [4]byte
	for {
		_, _ = rand.Read(b[:])
		v := binary.LittleEndian.Uint32(b[:])
		if v != 0 {
			return v
		}
	}
}

func (t *indexTable) newHandshakeIndex(peer *Peer) uint32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	for {
		idx := randomIndex()
		if _, exists := t.entries[idx]; !exists {
			t.entries[idx] = indexEntry{peer: peer, handshake: true}
			return idx
		}
	}
}

func (t *indexTable) swapForKeypair(idx uint32, kp *keypair) {
	if idx == 0 {
		return
	}
	t.mu.Lock()
	if cur, ok := t.entries[idx]; ok {
		cur.handshake = false
		cur.kp = kp
		t.entries[idx] = cur
	}
	t.mu.Unlock()
}

func (t *indexTable) delete(idx uint32) {
	if idx == 0 {
		return
	}
	t.mu.Lock()
	delete(t.entries, idx)
	t.mu.Unlock()
}

func (t *indexTable) lookup(idx uint32) (indexEntry, bool) {
	t.mu.RLock()
	e, ok := t.entries[idx]
	t.mu.RUnlock()
	return e, ok
}
