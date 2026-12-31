package encryption

import (
	"context"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	crand "crypto/rand"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/pool"
	"golang.org/x/sys/cpu"
	"lukechampine.com/blake3"
)

var (
	// Keep in sync with crypto/internal/fips140/aes/gcm.supportsAESGCM.
	hasGCMAsmAMD64 = cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ && cpu.X86.HasSSE41 && cpu.X86.HasSSSE3
	hasGCMAsmARM64 = cpu.ARM64.HasAES && cpu.ARM64.HasPMULL
	hasGCMAsmS390X = cpu.S390X.HasAES && cpu.S390X.HasAESCTR && cpu.S390X.HasGHASH
	hasGCMAsmPPC64 = runtime.GOARCH == "ppc64" || runtime.GOARCH == "ppc64le"

	HasAESGCMHardwareSupport = hasGCMAsmAMD64 || hasGCMAsmARM64 || hasGCMAsmS390X || hasGCMAsmPPC64
)

type ClientInstance struct {
	NfsPKeys      []any
	NfsPKeysBytes [][]byte
	Hash32s       [][32]byte
	RelaysLength  int
	XorMode       uint32
	Seconds       uint32
	PaddingLens   [][3]int
	PaddingGaps   [][3]int

	RWLock sync.RWMutex
	Expire time.Time
	PfsKey []byte
	Ticket []byte
}

func (i *ClientInstance) Init(nfsPKeysBytes [][]byte, xorMode, seconds uint32, padding string) (err error) {
	if i.NfsPKeys != nil {
		return errors.New("already initialized")
	}
	l := len(nfsPKeysBytes)
	if l == 0 {
		return errors.New("empty nfsPKeysBytes")
	}
	i.NfsPKeys = make([]any, l)
	i.NfsPKeysBytes = nfsPKeysBytes
	i.Hash32s = make([][32]byte, l)
	for j, k := range nfsPKeysBytes {
		if len(k) == 32 {
			if i.NfsPKeys[j], err = ecdh.X25519().NewPublicKey(k); err != nil {
				return
			}
			i.RelaysLength += 32 + 32
		} else {
			if i.NfsPKeys[j], err = mlkem.NewEncapsulationKey768(k); err != nil {
				return
			}
			i.RelaysLength += 1088 + 32
		}
		i.Hash32s[j] = blake3.Sum256(k)
	}
	i.RelaysLength -= 32
	i.XorMode = xorMode
	i.Seconds = seconds
	return ParsePadding(padding, &i.PaddingLens, &i.PaddingGaps)
}

func (i *ClientInstance) Handshake(conn net.Conn) (*CommonConn, error) {
	return i.HandshakeContext(context.Background(), conn)
}

func (i *ClientInstance) HandshakeContext(ctx context.Context, conn net.Conn) (*CommonConn, error) {
	if i.NfsPKeys == nil {
		return nil, errors.New("uninitialized")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c := NewCommonConn(conn, HasAESGCMHardwareSupport)

	ivAndRealysLength := 16 + i.RelaysLength
	pfsKeyExchangeLength := 18 + 1184 + 32 + 16
	use0RTT := false
	if i.Seconds > 0 {
		i.RWLock.RLock()
		use0RTT = time.Now().Before(i.Expire)
		i.RWLock.RUnlock()
	}
	var (
		clientHello   []byte
		helloOwned    bool
		paddingLength int
		paddingLens   []int
		paddingGaps   []time.Duration
	)
	if use0RTT {
		clientHello = pool.GetBuffer(ivAndRealysLength + 18 + 32)
	} else {
		paddingLength, paddingLens, paddingGaps = CreatPadding(i.PaddingLens, i.PaddingGaps)
		clientHello = pool.GetBuffer(ivAndRealysLength + pfsKeyExchangeLength + paddingLength)
	}
	helloOwned = true
	defer func() {
		if helloOwned && clientHello != nil {
			pool.PutBuffer(clientHello)
		}
	}()

	iv := clientHello[:16]
	crand.Read(iv)
	relays := clientHello[16:ivAndRealysLength]
	var nfsKey []byte
	var lastCTR cipher.Stream
	for j, k := range i.NfsPKeys {
		var index = 32
		if k, ok := k.(*ecdh.PublicKey); ok {
			privateKey, _ := ecdh.X25519().GenerateKey(crand.Reader)
			copy(relays, privateKey.PublicKey().Bytes())
			var err error
			nfsKey, err = privateKey.ECDH(k)
			if err != nil {
				return nil, err
			}
		}
		if k, ok := k.(*mlkem.EncapsulationKey768); ok {
			var ciphertext []byte
			nfsKey, ciphertext = k.Encapsulate()
			copy(relays, ciphertext)
			index = 1088
		}
		if i.XorMode > 0 { // this xor can (others can't) be recovered by client's config, revealing an X25519 public key / ML-KEM-768 ciphertext, that's why "native" values
			NewCTR(i.NfsPKeysBytes[j], iv).XORKeyStream(relays, relays[:index]) // make X25519 public key / ML-KEM-768 ciphertext distinguishable from random bytes
		}
		if lastCTR != nil {
			lastCTR.XORKeyStream(relays, relays[:32]) // make this relay irreplaceable
		}
		if j == len(i.NfsPKeys)-1 {
			break
		}
		lastCTR = NewCTR(nfsKey, iv)
		lastCTR.XORKeyStream(relays[index:], i.Hash32s[j+1][:])
		relays = relays[index+32:]
	}
	nfsAEAD := NewAEAD(iv, nfsKey, c.UseAES)

	var lenBuf [2]byte
	if i.Seconds > 0 {
		i.RWLock.RLock()
		if time.Now().Before(i.Expire) {
			c.Client = i
			if len(i.PfsKey)+len(nfsKey) <= len(c.unitedKeyBuf) {
				n := copy(c.unitedKeyBuf[:], i.PfsKey)
				n += copy(c.unitedKeyBuf[n:], nfsKey)
				c.UnitedKey = c.unitedKeyBuf[:n]
			} else {
				c.UnitedKey = append(i.PfsKey, nfsKey...) // different unitedKey for each connection
			}
			nfsAEAD.Seal(clientHello[:ivAndRealysLength], nil, putLength(lenBuf[:], 32), nil)
			nfsAEAD.Seal(clientHello[:ivAndRealysLength+18], nil, i.Ticket, nil)
			i.RWLock.RUnlock()
			c.PreWrite = clientHello[:ivAndRealysLength+18+32]
			c.preWritePooled = true
			helloOwned = false
			c.AEAD = NewAEAD(clientHello[ivAndRealysLength+18:ivAndRealysLength+18+32], c.UnitedKey, c.UseAES)
			if i.XorMode == 2 {
				c.Conn = NewXorConn(conn, NewCTR(c.UnitedKey, iv), nil, len(c.PreWrite), 16)
			}
			return c, nil
		}
		i.RWLock.RUnlock()
	}
	if use0RTT {
		// Ticket expired between the early check and the seal; grow for full 1-RTT.
		paddingLength, paddingLens, paddingGaps = CreatPadding(i.PaddingLens, i.PaddingGaps)
		fullHello := pool.GetBuffer(ivAndRealysLength + pfsKeyExchangeLength + paddingLength)
		copy(fullHello[:ivAndRealysLength], clientHello[:ivAndRealysLength])
		pool.PutBuffer(clientHello)
		clientHello = fullHello
	}

	pfsKeyExchange := clientHello[ivAndRealysLength : ivAndRealysLength+pfsKeyExchangeLength]
	nfsAEAD.Seal(pfsKeyExchange[:0], nil, putLength(lenBuf[:], pfsKeyExchangeLength-18), nil)
	mlkem768DKey, _ := mlkem.GenerateKey768()
	x25519SKey, _ := ecdh.X25519().GenerateKey(crand.Reader)
	var pfsPublicKey [1184 + 32]byte
	copy(pfsPublicKey[:], mlkem768DKey.EncapsulationKey().Bytes())
	copy(pfsPublicKey[1184:], x25519SKey.PublicKey().Bytes())
	nfsAEAD.Seal(pfsKeyExchange[:18], nil, pfsPublicKey[:], nil)

	padding := clientHello[ivAndRealysLength+pfsKeyExchangeLength:]
	nfsAEAD.Seal(padding[:0], nil, putLength(lenBuf[:], paddingLength-18), nil)
	clear(padding[18 : paddingLength-16])
	nfsAEAD.Seal(padding[:18], nil, padding[18:paddingLength-16], nil)

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	var stopCancel func() bool
	if ctx.Done() != nil {
		stopCancel = context.AfterFunc(ctx, func() {
			_ = conn.SetDeadline(time.Now())
		})
	}
	success := false
	defer func() {
		if !success && stopCancel != nil {
			stopCancel()
		}
	}()

	var gapTimer *time.Timer
	defer func() {
		if gapTimer != nil {
			gapTimer.Stop()
		}
	}()
	helloRem := clientHello
	paddingLens[0] = ivAndRealysLength + pfsKeyExchangeLength + paddingLens[0]
	for idx, l := range paddingLens { // sends padding in a fragmented way, to create variable traffic pattern, before inner VLESS flow takes control
		if l > 0 {
			if _, err := conn.Write(helloRem[:l]); err != nil {
				return nil, err
			}
			helloRem = helloRem[l:]
		}
		if len(paddingGaps) > idx && paddingGaps[idx] > 0 {
			if gapTimer == nil {
				gapTimer = time.NewTimer(paddingGaps[idx])
			} else {
				if !gapTimer.Stop() {
					select {
					case <-gapTimer.C:
					default:
					}
				}
				gapTimer.Reset(paddingGaps[idx])
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-gapTimer.C:
			}
		}
	}

	encryptedPfsPublicKey := pool.GetBuffer(1088 + 32 + 16)
	defer pool.PutBuffer(encryptedPfsPublicKey)
	if _, err := io.ReadFull(conn, encryptedPfsPublicKey); err != nil {
		return nil, err
	}
	if _, err := nfsAEAD.Open(encryptedPfsPublicKey[:0], MaxNonce, encryptedPfsPublicKey, nil); err != nil {
		return nil, err
	}
	mlkem768Key, err := mlkem768DKey.Decapsulate(encryptedPfsPublicKey[:1088])
	if err != nil {
		return nil, err
	}
	peerX25519PKey, err := ecdh.X25519().NewPublicKey(encryptedPfsPublicKey[1088 : 1088+32])
	if err != nil {
		return nil, err
	}
	x25519Key, err := x25519SKey.ECDH(peerX25519PKey)
	if err != nil {
		return nil, err
	}
	var pfsKey [32 + 32]byte
	copy(pfsKey[:32], mlkem768Key)
	copy(pfsKey[32:], x25519Key)
	if len(pfsKey)+len(nfsKey) <= len(c.unitedKeyBuf) {
		n := copy(c.unitedKeyBuf[:], pfsKey[:])
		n += copy(c.unitedKeyBuf[n:], nfsKey)
		c.UnitedKey = c.unitedKeyBuf[:n]
	} else {
		c.UnitedKey = make([]byte, len(pfsKey)+len(nfsKey))
		copy(c.UnitedKey, pfsKey[:])
		copy(c.UnitedKey[len(pfsKey):], nfsKey)
	}
	c.AEAD = NewAEAD(pfsPublicKey[:], c.UnitedKey, c.UseAES)
	c.PeerAEAD = NewAEAD(encryptedPfsPublicKey[:1088+32], c.UnitedKey, c.UseAES)

	var encryptedTicket [32]byte
	if _, err := io.ReadFull(conn, encryptedTicket[:]); err != nil {
		return nil, err
	}
	if _, err := c.PeerAEAD.Open(encryptedTicket[:0], nil, encryptedTicket[:], nil); err != nil {
		return nil, err
	}
	seconds := DecodeLength(encryptedTicket[:])

	if i.Seconds > 0 && seconds > 0 {
		pfsCopy := make([]byte, len(pfsKey))
		copy(pfsCopy, pfsKey[:])
		ticketCopy := make([]byte, 16)
		copy(ticketCopy, encryptedTicket[:16])
		i.RWLock.Lock()
		i.Expire = time.Now().Add(time.Duration(seconds) * time.Second)
		i.PfsKey = pfsCopy
		i.Ticket = ticketCopy
		i.RWLock.Unlock()
	}

	var encryptedLength [18]byte
	if _, err := io.ReadFull(conn, encryptedLength[:]); err != nil {
		return nil, err
	}
	if _, err := c.PeerAEAD.Open(encryptedLength[:0], nil, encryptedLength[:], nil); err != nil {
		return nil, err
	}
	length := DecodeLength(encryptedLength[:2])
	c.peerPaddingLen = length // important: allows server sends padding slowly, eliminating 1-RTT's traffic pattern

	if i.XorMode == 2 {
		c.Conn = NewXorConn(conn, NewCTR(c.UnitedKey, iv), NewCTR(c.UnitedKey, encryptedTicket[:16]), 0, length)
	}
	if stopCancel != nil && !stopCancel() {
		return nil, ctx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	success = true
	return c, nil
}
