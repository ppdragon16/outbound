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
	"math/rand"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/blake2b"
)

const (
	smPSKMinLen = 4
	smSaltLen   = 8
	smKeyLen    = blake2b.Size256
)

var _ obfuscator = (*salamanderObfuscator)(nil)

var ErrPSKTooShort = fmt.Errorf("PSK must be at least %d bytes", smPSKMinLen)

// salamanderObfuscator obfuscates each packet with the BLAKE2b-256 hash of a
// pre-shared key combined with a random salt.
// Packet format: [8-byte salt][payload]
type salamanderObfuscator struct {
	PSK     []byte
	RandSrc *rand.Rand

	lk       sync.Mutex
	keyInput []byte
}

func newSalamanderObfuscator(psk []byte) (*salamanderObfuscator, error) {
	if len(psk) < smPSKMinLen {
		return nil, ErrPSKTooShort
	}
	pskCopy := append([]byte(nil), psk...)
	keyInput := make([]byte, len(pskCopy)+smSaltLen)
	copy(keyInput, pskCopy)
	return &salamanderObfuscator{
		PSK:      pskCopy,
		RandSrc:  rand.New(rand.NewSource(time.Now().UnixNano())),
		keyInput: keyInput,
	}, nil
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
	o.lk.Lock()
	_, _ = o.RandSrc.Read(out[:smSaltLen])
	key := o.keyLocked(out[:smSaltLen])
	o.lk.Unlock()
	xorKeyStream(out[smSaltLen:], in, &key)
	return outLen
}

func (o *salamanderObfuscator) Deobfuscate(in, out []byte) int {
	outLen := len(in) - smSaltLen
	if outLen <= 0 || len(out) < outLen {
		return 0
	}
	o.lk.Lock()
	key := o.keyLocked(in[:smSaltLen])
	o.lk.Unlock()
	xorKeyStream(out, in[smSaltLen:], &key)
	return outLen
}

// xorKeyStream writes src XOR keystream to dst, the keystream being key
// repeated every smKeyLen bytes and phase-locked to the payload offset: dst[i]
// = src[i] ^ key[i%smKeyLen]. dst must be at least len(src) long and is written
// only within that range.
//
// Whole key blocks go through 64-bit words and the tail through bytes; both
// produce identical output, so the wire format is unchanged. The Go compiler
// does not vectorize the byte loop, which made it ~90% of the per-packet
// obfuscation cost for a 1200-byte QUIC packet (the BLAKE2b block is ~130 ns,
// the byte loop ~700 ns). The XOR is endianness-agnostic because the key and
// the payload are read through the same word layout.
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

func (o *salamanderObfuscator) keyLocked(salt []byte) [smKeyLen]byte {
	copy(o.keyInput[len(o.PSK):], salt[:smSaltLen])
	return blake2b.Sum256(o.keyInput)
}
