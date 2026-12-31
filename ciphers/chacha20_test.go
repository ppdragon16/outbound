package ciphers

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/bits"
	"testing"
)

// refDJBChaCha20Block computes a single 64-byte DJB ChaCha20 keystream block
// directly from the quarter-round definition for an arbitrary 64-bit counter.
func refDJBChaCha20Block(key [32]byte, nonce [8]byte, counter uint64) [64]byte {
	var st [16]uint32
	st[0] = 0x61707865
	st[1] = 0x3320646e
	st[2] = 0x79622d32
	st[3] = 0x6b206574
	for i := range 8 {
		st[4+i] = binary.LittleEndian.Uint32(key[4*i : 4*i+4])
	}
	st[12] = uint32(counter)
	st[13] = uint32(counter >> 32)
	st[14] = binary.LittleEndian.Uint32(nonce[0:4])
	st[15] = binary.LittleEndian.Uint32(nonce[4:8])

	w := st
	qr := func(a, b, c, d int) {
		w[a] += w[b]
		w[d] = bits.RotateLeft32(w[d]^w[a], 16)
		w[c] += w[d]
		w[b] = bits.RotateLeft32(w[b]^w[c], 12)
		w[a] += w[b]
		w[d] = bits.RotateLeft32(w[d]^w[a], 8)
		w[c] += w[d]
		w[b] = bits.RotateLeft32(w[b]^w[c], 7)
	}
	for range 10 {
		qr(0, 4, 8, 12)
		qr(1, 5, 9, 13)
		qr(2, 6, 10, 14)
		qr(3, 7, 11, 15)
		qr(0, 5, 10, 15)
		qr(1, 6, 11, 12)
		qr(2, 7, 8, 13)
		qr(3, 4, 9, 14)
	}
	var out [64]byte
	for i := range 16 {
		binary.LittleEndian.PutUint32(out[4*i:4*i+4], w[i]+st[i])
	}
	return out
}

func TestDJBChaCha20Vectors(t *testing.T) {
	// Test vectors from draft-strombergson-chacha-test-vectors-01 (TC1..TC4).
	vectors := []struct {
		name   string
		key    []byte
		iv     []byte
		stream []byte
	}{
		{
			name: "TC1_zero_key_zero_iv",
			key:  make([]byte, 32),
			iv:   make([]byte, 8),
			stream: []byte{
				0x76, 0xb8, 0xe0, 0xad, 0xa0, 0xf1, 0x3d, 0x90,
				0x40, 0x5d, 0x6a, 0xe5, 0x53, 0x86, 0xbd, 0x28,
				0xbd, 0xd2, 0x19, 0xb8, 0xa0, 0x8d, 0xed, 0x1a,
				0xa8, 0x36, 0xef, 0xcc, 0x8b, 0x77, 0x0d, 0xc7,
				0xda, 0x41, 0x59, 0x7c, 0x51, 0x57, 0x48, 0x8d,
				0x77, 0x24, 0xe0, 0x3f, 0xb8, 0xd8, 0x4a, 0x37,
				0x6a, 0x43, 0xb8, 0xf4, 0x15, 0x18, 0xa1, 0x1c,
				0xc3, 0x87, 0xb6, 0x69, 0xb2, 0xee, 0x65, 0x86,
				0x9f, 0x07, 0xe7, 0xbe, 0x55, 0x51, 0x38, 0x7a,
				0x98, 0xba, 0x97, 0x7c, 0x73, 0x2d, 0x08, 0x0d,
				0xcb, 0x0f, 0x29, 0xa0, 0x48, 0xe3, 0x65, 0x69,
				0x12, 0xc6, 0x53, 0x3e, 0x32, 0xee, 0x7a, 0xed,
				0x29, 0xb7, 0x21, 0x76, 0x9c, 0xe6, 0x4e, 0x43,
				0xd5, 0x71, 0x33, 0xb0, 0x74, 0xd8, 0x39, 0xd5,
				0x31, 0xed, 0x1f, 0x28, 0x51, 0x0a, 0xfb, 0x45,
				0xac, 0xe1, 0x0a, 0x1f, 0x4b, 0x79, 0x4d, 0x6f,
			},
		},
		{
			name: "TC2_bit0_key_zero_iv",
			key: func() []byte {
				k := make([]byte, 32)
				k[0] = 0x01
				return k
			}(),
			iv: make([]byte, 8),
			stream: []byte{
				0xc5, 0xd3, 0x0a, 0x7c, 0xe1, 0xec, 0x11, 0x93,
				0x78, 0xc8, 0x4f, 0x48, 0x7d, 0x77, 0x5a, 0x85,
				0x42, 0xf1, 0x3e, 0xce, 0x23, 0x8a, 0x94, 0x55,
				0xe8, 0x22, 0x9e, 0x88, 0x8d, 0xe8, 0x5b, 0xbd,
				0x29, 0xeb, 0x63, 0xd0, 0xa1, 0x7a, 0x5b, 0x99,
				0x9b, 0x52, 0xda, 0x22, 0xbe, 0x40, 0x23, 0xeb,
				0x07, 0x62, 0x0a, 0x54, 0xf6, 0xfa, 0x6a, 0xd8,
				0x73, 0x7b, 0x71, 0xeb, 0x04, 0x64, 0xda, 0xc0,
				0x10, 0xf6, 0x56, 0xe6, 0xd1, 0xfd, 0x55, 0x05,
				0x3e, 0x50, 0xc4, 0x87, 0x5c, 0x99, 0x30, 0xa3,
				0x3f, 0x6d, 0x02, 0x63, 0xbd, 0x14, 0xdf, 0xd6,
				0xab, 0x8c, 0x70, 0x52, 0x1c, 0x19, 0x33, 0x8b,
				0x23, 0x08, 0xb9, 0x5c, 0xf8, 0xd0, 0xbb, 0x7d,
				0x20, 0x2d, 0x21, 0x02, 0x78, 0x0e, 0xa3, 0x52,
				0x8f, 0x1c, 0xb4, 0x85, 0x60, 0xf7, 0x6b, 0x20,
				0xf3, 0x82, 0xb9, 0x42, 0x50, 0x0f, 0xce, 0xac,
			},
		},
		{
			name: "TC3_zero_key_bit0_iv",
			key:  make([]byte, 32),
			iv:   []byte{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
			stream: []byte{
				0xef, 0x3f, 0xdf, 0xd6, 0xc6, 0x15, 0x78, 0xfb,
				0xf5, 0xcf, 0x35, 0xbd, 0x3d, 0xd3, 0x3b, 0x80,
				0x09, 0x63, 0x16, 0x34, 0xd2, 0x1e, 0x42, 0xac,
				0x33, 0x96, 0x0b, 0xd1, 0x38, 0xe5, 0x0d, 0x32,
				0x11, 0x1e, 0x4c, 0xaf, 0x23, 0x7e, 0xe5, 0x3c,
				0xa8, 0xad, 0x64, 0x26, 0x19, 0x4a, 0x88, 0x54,
				0x5d, 0xdc, 0x49, 0x7a, 0x0b, 0x46, 0x6e, 0x7d,
				0x6b, 0xbd, 0xb0, 0x04, 0x1b, 0x2f, 0x58, 0x6b,
				0x53, 0x05, 0xe5, 0xe4, 0x4a, 0xff, 0x19, 0xb2,
				0x35, 0x93, 0x61, 0x44, 0x67, 0x5e, 0xfb, 0xe4,
				0x40, 0x9e, 0xb7, 0xe8, 0xe5, 0xf1, 0x43, 0x0f,
				0x5f, 0x58, 0x36, 0xae, 0xb4, 0x9b, 0xb5, 0x32,
				0x8b, 0x01, 0x7c, 0x4b, 0x9d, 0xc1, 0x1f, 0x8a,
				0x03, 0x86, 0x3f, 0xa8, 0x03, 0xdc, 0x71, 0xd5,
				0x72, 0x6b, 0x2b, 0x6b, 0x31, 0xaa, 0x32, 0x70,
				0x8a, 0xfe, 0x5a, 0xf1, 0xd6, 0xb6, 0x90, 0x58,
			},
		},
		{
			name: "TC4_all_ones",
			key:  bytes.Repeat([]byte{0xff}, 32),
			iv:   bytes.Repeat([]byte{0xff}, 8),
			stream: []byte{
				0xd9, 0xbf, 0x3f, 0x6b, 0xce, 0x6e, 0xd0, 0xb5,
				0x42, 0x54, 0x55, 0x77, 0x67, 0xfb, 0x57, 0x44,
				0x3d, 0xd4, 0x77, 0x89, 0x11, 0xb6, 0x06, 0x05,
				0x5c, 0x39, 0xcc, 0x25, 0xe6, 0x74, 0xb8, 0x36,
				0x3f, 0xea, 0xbc, 0x57, 0xfd, 0xe5, 0x4f, 0x79,
				0x0c, 0x52, 0xc8, 0xae, 0x43, 0x24, 0x0b, 0x79,
				0xd4, 0x90, 0x42, 0xb7, 0x77, 0xbf, 0xd6, 0xcb,
				0x80, 0xe9, 0x31, 0x27, 0x0b, 0x7f, 0x50, 0xeb,
				0x5b, 0xac, 0x2a, 0xcd, 0x86, 0xa8, 0x36, 0xc5,
				0xdc, 0x98, 0xc1, 0x16, 0xc1, 0x21, 0x7e, 0xc3,
				0x1d, 0x3a, 0x63, 0xa9, 0x45, 0x13, 0x19, 0xf0,
				0x97, 0xf3, 0xb4, 0xd6, 0xda, 0xb0, 0x77, 0x87,
				0x19, 0x47, 0x7d, 0x24, 0xd2, 0x4b, 0x40, 0x3a,
				0x12, 0x24, 0x1d, 0x7c, 0xca, 0x06, 0x4f, 0x79,
				0x0f, 0x1d, 0x51, 0xcc, 0xaf, 0xf6, 0xb1, 0x66,
				0x7d, 0x4b, 0xbc, 0xa1, 0x95, 0x8c, 0x43, 0x06,
			},
		},
	}

	for _, tc := range vectors {
		t.Run(tc.name, func(t *testing.T) {
			// Single-shot keystream check.
			s, err := newChaCha20Stream(tc.key, tc.iv, Encrypt)
			if err != nil {
				t.Fatalf("newChaCha20Stream: %v", err)
			}
			zeros := make([]byte, len(tc.stream))
			got := make([]byte, len(tc.stream))
			s.XORKeyStream(got, zeros)
			if !bytes.Equal(got, tc.stream) {
				t.Fatalf("full keystream mismatch:\ngot:  %x\nwant: %x", got, tc.stream)
			}

			// Chunked / unaligned streaming check.
			s2, err := newChaCha20Stream(tc.key, tc.iv, Encrypt)
			if err != nil {
				t.Fatalf("newChaCha20Stream: %v", err)
			}
			got2 := make([]byte, len(tc.stream))
			chunkSizes := []int{1, 7, 13, 43, 64}
			for off, ci := 0, 0; off < len(got2); ci++ {
				step := chunkSizes[ci%len(chunkSizes)]
				end := min(off+step, len(got2))
				s2.XORKeyStream(got2[off:end], zeros[off:end])
				off = end
			}
			if !bytes.Equal(got2, tc.stream) {
				t.Fatalf("chunked keystream mismatch:\ngot:  %x\nwant: %x", got2, tc.stream)
			}
		})
	}

	// Bulk >512B check against reference block function (covers SIMD multi-block paths).
	var key [32]byte
	for i := range key {
		key[i] = byte(i*13 + 5)
	}
	nonce := [8]byte{0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60, 0x71}
	var wantBulk []byte
	for blk := uint64(0); blk < 12; blk++ {
		b := refDJBChaCha20Block(key, nonce, blk)
		wantBulk = append(wantBulk, b[:]...)
	}
	sBulk, err := newChaCha20Stream(key[:], nonce[:], Encrypt)
	if err != nil {
		t.Fatal(err)
	}
	gotBulk := make([]byte, len(wantBulk))
	sBulk.XORKeyStream(gotBulk, make([]byte, len(wantBulk)))
	if !bytes.Equal(gotBulk, wantBulk) {
		t.Fatal("768B bulk DJB keystream mismatch")
	}
}

func TestChaCha20IETFRoundTripAndRFC8439Vector(t *testing.T) {
	testBlockCipher(t, "chacha20-ietf")

	// RFC 8439 Section 2.4.2 key and nonce (block 0 followed by block 1).
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	nonce := []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00}
	plaintext := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	// RFC 8439 Section 2.4.2 starts at counter=1, so prepend 64 zero bytes for counter=0.
	wantBlock1Cipher := []byte{
		0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80,
		0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d, 0x69, 0x81,
		0xe9, 0x7e, 0x7a, 0xec, 0x1d, 0x43, 0x60, 0xc2,
		0x0a, 0x27, 0xaf, 0xcc, 0xfd, 0x9f, 0xae, 0x0b,
		0xf9, 0x1b, 0x65, 0xc5, 0x52, 0x47, 0x33, 0xab,
		0x8f, 0x59, 0x3d, 0xab, 0xcd, 0x62, 0xb3, 0x57,
		0x16, 0x39, 0xd6, 0x24, 0xe6, 0x51, 0x52, 0xab,
		0x8f, 0x53, 0x0c, 0x35, 0x9f, 0x08, 0x61, 0xd8,
		0x07, 0xca, 0x0d, 0xbf, 0x50, 0x0d, 0x6a, 0x61,
		0x56, 0xa3, 0x8e, 0x08, 0x8a, 0x22, 0xb6, 0x5e,
		0x52, 0xbc, 0x51, 0x4d, 0x16, 0xcc, 0xf8, 0x06,
		0x81, 0x8c, 0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36,
		0x5a, 0xf9, 0x0b, 0xbf, 0x74, 0xa3, 0x5b, 0xe6,
		0xb4, 0x0b, 0x8e, 0xed, 0xf2, 0x78, 0x5e, 0x42,
		0x87, 0x4d,
	}

	s, err := newChaCha20IETFStream(key, nonce, Encrypt)
	if err != nil {
		t.Fatalf("newChaCha20IETFStream: %v", err)
	}
	var discard [64]byte
	s.XORKeyStream(discard[:], discard[:])
	got := make([]byte, len(plaintext))
	s.XORKeyStream(got, plaintext)
	if !bytes.Equal(got, wantBlock1Cipher) {
		t.Fatalf("RFC 8439 ciphertext mismatch:\ngot:  %x\nwant: %x", got, wantBlock1Cipher)
	}
}

func TestDJBChaCha20CounterEpochRollover(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i*7 + 3)
	}
	nonce := [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}

	// Expected keystream for blocks 0xffffffff, 0x100000000, 0x100000001.
	var want []byte
	for _, ctr := range []uint64{math.MaxUint32, uint64(1) << 32, (uint64(1) << 32) + 1} {
		b := refDJBChaCha20Block(key, nonce, ctr)
		want = append(want, b[:]...)
	}

	for _, splitAt := range []int{0, 17, 64, 90} {
		raw, err := newChaCha20Stream(key[:], nonce[:], Encrypt)
		if err != nil {
			t.Fatal(err)
		}
		s := raw.(*djbChaCha20Stream)
		s.inner.SetCounter(math.MaxUint32)
		s.rem = 64

		zeros := make([]byte, len(want))
		got := make([]byte, len(want))
		if splitAt > 0 {
			s.XORKeyStream(got[:splitAt], zeros[:splitAt])
			s.XORKeyStream(got[splitAt:], zeros[splitAt:])
		} else {
			s.XORKeyStream(got, zeros)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("splitAt=%d: rollover keystream mismatch:\ngot:  %x\nwant: %x", splitAt, got, want)
		}
		if s.counterHi != 1 {
			t.Fatalf("splitAt=%d: counterHi = %d, want 1", splitAt, s.counterHi)
		}
		if s.rem != chacha20EpochBytes-128 {
			t.Fatalf("splitAt=%d: rem = %d, want %d", splitAt, s.rem, chacha20EpochBytes-128)
		}
	}

	// In-place (dst == src) across epoch rollover.
	{
		raw, err := newChaCha20Stream(key[:], nonce[:], Encrypt)
		if err != nil {
			t.Fatal(err)
		}
		s := raw.(*djbChaCha20Stream)
		s.inner.SetCounter(math.MaxUint32)
		s.rem = 64

		buf := make([]byte, len(want))
		for i := range buf {
			buf[i] = byte(i)
		}
		orig := append([]byte(nil), buf...)
		s.XORKeyStream(buf, buf)
		for i := range buf {
			if buf[i] != orig[i]^want[i] {
				t.Fatalf("in-place rollover mismatch at %d: got %x want %x", i, buf[i], orig[i]^want[i])
			}
		}
	}

	// 4-block SIMD boundary (counter = 0xfffffffc, rem = 256): exercises
	// x/crypto/chacha20 bufSize=256 wrap + buffered tail drain across rollover.
	{
		var wantSIMD []byte
		for blk := uint64(math.MaxUint32 - 3); blk <= (uint64(1)<<32)+1; blk++ {
			b := refDJBChaCha20Block(key, nonce, blk)
			wantSIMD = append(wantSIMD, b[:]...)
		}
		raw, err := newChaCha20Stream(key[:], nonce[:], Encrypt)
		if err != nil {
			t.Fatal(err)
		}
		s := raw.(*djbChaCha20Stream)
		s.inner.SetCounter(math.MaxUint32 - 3)
		s.rem = 256

		zeros := make([]byte, len(wantSIMD))
		got := make([]byte, len(wantSIMD))
		s.XORKeyStream(got[:10], zeros[:10])
		s.XORKeyStream(got[10:310], zeros[10:310])
		s.XORKeyStream(got[310:], zeros[310:])
		if !bytes.Equal(got, wantSIMD) {
			t.Fatal("4-block SIMD boundary rollover mismatch")
		}
		if s.counterHi != 1 {
			t.Fatalf("counterHi = %d, want 1", s.counterHi)
		}
	}
}

func TestChaCha20ValidationOverlapOverflowAndKeyIsolation(t *testing.T) {
	// Key and nonce validation for both DJB (8B) and IETF (12B) constructors.
	if _, err := newChaCha20Stream(make([]byte, 16), make([]byte, 8), Encrypt); err == nil {
		t.Fatal("expected error for short DJB key")
	}
	if _, err := newChaCha20Stream(make([]byte, 32), make([]byte, 12), Encrypt); err == nil {
		t.Fatal("expected error for 12-byte nonce in DJB constructor")
	}
	if _, err := newChaCha20Stream(make([]byte, 32), make([]byte, 24), Encrypt); err == nil {
		t.Fatal("expected error for 24-byte nonce in DJB constructor")
	}
	if _, err := newChaCha20IETFStream(make([]byte, 16), make([]byte, 12), Encrypt); err == nil {
		t.Fatal("expected error for short IETF key")
	}
	if _, err := newChaCha20IETFStream(make([]byte, 32), make([]byte, 8), Encrypt); err == nil {
		t.Fatal("expected error for 8-byte nonce in IETF constructor")
	}
	if _, err := newChaCha20IETFStream(make([]byte, 32), make([]byte, 24), Encrypt); err == nil {
		t.Fatal("expected error for 24-byte nonce in IETF constructor")
	}

	// Mutating caller key/iv after construction must not affect epoch rollover.
	key := make([]byte, 32)
	iv := make([]byte, 8)
	for i := range key {
		key[i] = byte(i + 1)
	}
	for i := range iv {
		iv[i] = byte(0x80 + i)
	}
	var keyArr [32]byte
	var ivArr [8]byte
	copy(keyArr[:], key)
	copy(ivArr[:], iv)

	raw, err := newChaCha20Stream(key, iv, Encrypt)
	if err != nil {
		t.Fatal(err)
	}
	clear(key)
	clear(iv)
	djb := raw.(*djbChaCha20Stream)
	djb.inner.SetCounter(math.MaxUint32)
	djb.rem = 64
	out := make([]byte, 128)
	djb.XORKeyStream(out, make([]byte, 128))
	wantNext := refDJBChaCha20Block(keyArr, ivArr, uint64(1)<<32)
	if !bytes.Equal(out[64:], wantNext[:]) {
		t.Fatal("caller key/iv mutation corrupted rollover keystream")
	}

	// Zero-length no-op and len(dst) > len(src) (tail untouched + adjacent slices valid).
	s, err := newChaCha20Stream(keyArr[:], ivArr[:], Encrypt)
	if err != nil {
		t.Fatal(err)
	}
	s.XORKeyStream(nil, nil)

	shared := bytes.Repeat([]byte{0xAA}, 100)
	// dst = shared[0:100], src = shared[50:100]: dst[:len(src)] is shared[0:50],
	// which is disjoint from src = shared[50:100] and must succeed without touching shared[50:100].
	s.XORKeyStream(shared[:100], shared[50:100])
	if !bytes.Equal(shared[50:100], bytes.Repeat([]byte{0xAA}, 50)) {
		t.Fatal("XORKeyStream clobbered bytes beyond dst[:len(src)]")
	}

	// Short dst panic must not mutate state across rollover.
	raw2, _ := newChaCha20Stream(keyArr[:], ivArr[:], Encrypt)
	djb2 := raw2.(*djbChaCha20Stream)
	djb2.inner.SetCounter(math.MaxUint32)
	djb2.rem = 4
	assertPanics(t, "short dst", func() {
		djb2.XORKeyStream(make([]byte, 8), make([]byte, 16))
	})
	if djb2.counterHi != 0 || djb2.rem != 4 {
		t.Fatalf("short dst panic mutated state: counterHi=%d rem=%d", djb2.counterHi, djb2.rem)
	}

	// Inexact overlap spanning epoch rollover must panic without mutating dst or state.
	raw3, _ := newChaCha20Stream(keyArr[:], ivArr[:], Encrypt)
	djb3 := raw3.(*djbChaCha20Stream)
	djb3.inner.SetCounter(math.MaxUint32)
	djb3.rem = 10
	buf := bytes.Repeat([]byte{0x55}, 30)
	assertPanics(t, "inexact overlap across rollover", func() {
		djb3.XORKeyStream(buf[10:30], buf[0:20])
	})
	if !bytes.Equal(buf, bytes.Repeat([]byte{0x55}, 30)) {
		t.Fatal("inexact overlap panic mutated dst buffer")
	}
	if djb3.counterHi != 0 || djb3.rem != 10 {
		t.Fatalf("inexact overlap panic mutated state: counterHi=%d rem=%d", djb3.counterHi, djb3.rem)
	}

	// 64-bit counterHi overflow must panic without mutating state.
	raw4, _ := newChaCha20Stream(keyArr[:], ivArr[:], Encrypt)
	djb4 := raw4.(*djbChaCha20Stream)
	djb4.counterHi = math.MaxUint32
	djb4.inner.SetCounter(math.MaxUint32)
	djb4.rem = 8
	assertPanics(t, "64-bit counter overflow", func() {
		djb4.XORKeyStream(make([]byte, 16), make([]byte, 16))
	})
	if djb4.counterHi != math.MaxUint32 || djb4.rem != 8 {
		t.Fatalf("counter overflow panic mutated state: counterHi=%d rem=%d", djb4.counterHi, djb4.rem)
	}
}

func assertPanics(t *testing.T, label string, fn func()) {
	t.Helper()
	var panicked bool
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		fn()
	}()
	if !panicked {
		t.Fatalf("%s: expected panic", label)
	}
}
