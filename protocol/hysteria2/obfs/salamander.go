/*
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Salamander packet obfuscation for Hysteria2, ported from
 * github.com/apernet/hysteria (extras/obfs/salamander.go), AGPL-3.0.
 *
 * Wire format per packet: [8-byte random salt][payload XOR BLAKE2b-256(PSK || salt)]
 */

package obfs

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"

	"golang.org/x/crypto/blake2b"
)

const (
	smPSKMinLen = 4
	smSaltLen   = 8
	smKeyLen    = blake2b.Size256

	// smStackBufLen fits PSK + 8-byte salt on the stack for PSKs <= 120 bytes,
	// eliminating both locking and heap allocation on the hot path.
	smStackBufLen = 128
	smMaxStackPSK = smStackBufLen - smSaltLen
)

var _ obfuscator = (*salamanderObfuscator)(nil)

var ErrPSKTooShort = fmt.Errorf("PSK must be at least %d bytes", smPSKMinLen)

// salamanderObfuscator obfuscates each packet with the BLAKE2b-256 hash of a
// pre-shared key combined with a random salt.
// Packet format: [8-byte salt][payload]
type salamanderObfuscator struct {
	PSK          []byte
	keyInputPool sync.Pool // only used when len(PSK) > smMaxStackPSK
}

func newSalamanderObfuscator(psk []byte) (*salamanderObfuscator, error) {
	if len(psk) < smPSKMinLen {
		return nil, ErrPSKTooShort
	}
	pskCopy := append([]byte(nil), psk...)
	o := &salamanderObfuscator{
		PSK: pskCopy,
	}
	if len(pskCopy) > smMaxStackPSK {
		o.keyInputPool.New = func() any {
			buf := make([]byte, len(pskCopy)+smSaltLen)
			copy(buf, pskCopy)
			return &buf
		}
	}
	return o, nil
}

// WrapPacketConnSalamander wraps conn with Salamander obfuscation: each
// outbound packet is XOR'd with BLAKE2b-256(PSK || random salt) and the
// 8-byte salt is prepended on the wire.
func WrapPacketConnSalamander(conn net.PacketConn, psk []byte) (net.PacketConn, error) {
	ob, err := newSalamanderObfuscator(psk)
	if err != nil {
		return nil, err
	}
	return wrapPacketConn(conn, ob), nil
}

func (o *salamanderObfuscator) Obfuscate(in, out []byte) int {
	outLen := len(in) + smSaltLen
	if len(out) < outLen {
		return 0
	}
	binary.LittleEndian.PutUint64(out[:smSaltLen], rand.Uint64())
	key := o.key(out[:smSaltLen])
	xorKeyStream(out[smSaltLen:], in, &key)
	return outLen
}

func (o *salamanderObfuscator) Deobfuscate(in, out []byte) int {
	outLen := len(in) - smSaltLen
	if outLen <= 0 || len(out) < outLen {
		return 0
	}
	key := o.key(in[:smSaltLen])
	xorKeyStream(out, in[smSaltLen:], &key)
	return outLen
}

// xorKeyStream writes src XOR keystream to dst, the keystream being key
// repeated every smKeyLen bytes and phase-locked to the payload offset: dst[i]
// = src[i] ^ key[i%smKeyLen]. dst must be at least len(src) long and is written
// only within that range.
func xorKeyStream(dst, src []byte, key *[smKeyLen]byte) {
	k0 := binary.LittleEndian.Uint64(key[0:])
	k1 := binary.LittleEndian.Uint64(key[8:])
	k2 := binary.LittleEndian.Uint64(key[16:])
	k3 := binary.LittleEndian.Uint64(key[24:])
	i := 0
	for ; i+smKeyLen <= len(src); i += smKeyLen {
		binary.LittleEndian.PutUint64(dst[i:], binary.LittleEndian.Uint64(src[i:])^k0)
		binary.LittleEndian.PutUint64(dst[i+8:], binary.LittleEndian.Uint64(src[i+8:])^k1)
		binary.LittleEndian.PutUint64(dst[i+16:], binary.LittleEndian.Uint64(src[i+16:])^k2)
		binary.LittleEndian.PutUint64(dst[i+24:], binary.LittleEndian.Uint64(src[i+24:])^k3)
	}
	for ; i < len(src); i++ {
		dst[i] = src[i] ^ key[i%smKeyLen]
	}
}

// Overhead is the salt prefixed to every packet.
func (o *salamanderObfuscator) Overhead() int {
	return smSaltLen
}

func (o *salamanderObfuscator) key(salt []byte) [smKeyLen]byte {
	if len(o.PSK) <= smMaxStackPSK {
		var buf [smStackBufLen]byte
		n := copy(buf[:], o.PSK)
		copy(buf[n:n+smSaltLen], salt[:smSaltLen])
		return blake2b.Sum256(buf[:n+smSaltLen])
	}
	bp := o.keyInputPool.Get().(*[]byte)
	buf := *bp
	copy(buf[len(o.PSK):], salt[:smSaltLen])
	sum := blake2b.Sum256(buf)
	o.keyInputPool.Put(bp)
	return sum
}
