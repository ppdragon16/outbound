package ciphers

import (
	"bytes"
	"math"
	"testing"
)

func TestSlidingWindowFilterReplayAndShift(t *testing.T) {
	f := NewSlidingWindowFilter(128)
	if len(f.window) != 2 {
		t.Fatalf("len(window) = %d words, want 2 for 128-bit window", len(f.window))
	}

	// First packet (including ID 0) must be accepted once and rejected on replay.
	if !f.CheckAndUpdate(0) {
		t.Fatal("packet 0 should be accepted initially")
	}
	if f.CheckAndUpdate(0) {
		t.Fatal("packet 0 replay must be rejected")
	}

	// Advancing to 10 must mark bit 0 (10) AND retain bit 10 (0).
	if !f.CheckAndUpdate(10) {
		t.Fatal("packet 10 should be accepted")
	}
	if f.CheckAndUpdate(10) {
		t.Fatal("packet 10 replay must be rejected (bit 0 must be set on advance)")
	}
	if f.CheckAndUpdate(0) {
		t.Fatal("packet 0 must remain marked after advancing to 10")
	}

	// Out-of-order unseen packet inside window is accepted once.
	if !f.CheckAndUpdate(5) {
		t.Fatal("unseen out-of-order packet 5 should be accepted")
	}
	if f.CheckAndUpdate(5) {
		t.Fatal("packet 5 replay must be rejected")
	}

	// Advance across 64-bit word boundary: latest = 64 -> distance(0)=64 (word 1 bit 0), distance(10)=54, distance(5)=59.
	if !f.CheckAndUpdate(64) {
		t.Fatal("packet 64 should be accepted")
	}
	if f.CheckAndUpdate(64) || f.CheckAndUpdate(10) || f.CheckAndUpdate(5) || f.CheckAndUpdate(0) {
		t.Fatal("previously seen packets must still be rejected across 64-bit word boundary")
	}
	if !f.CheckAndUpdate(63) || !f.CheckAndUpdate(1) {
		t.Fatal("unseen packets 63 and 1 inside window should be accepted")
	}
	if f.CheckAndUpdate(63) || f.CheckAndUpdate(1) {
		t.Fatal("replays of 63 and 1 must be rejected")
	}

	// Advance to 128: packet 0 is now at distance 128 (>= windowSize), packet 1 is at distance 127 (still seen).
	if !f.CheckAndUpdate(128) {
		t.Fatal("packet 128 should be accepted")
	}
	if f.CheckAndUpdate(0) {
		t.Fatal("packet 0 outside 128-packet window must be rejected")
	}
	if f.CheckAndUpdate(1) {
		t.Fatal("packet 1 replay at distance 127 must be rejected")
	}
	if !f.CheckAndUpdate(2) {
		t.Fatal("unseen packet 2 at distance 126 should be accepted")
	}

	// Large jump (>= windowSize) clears old bits and marks new latest.
	if !f.CheckAndUpdate(500) {
		t.Fatal("packet 500 should be accepted")
	}
	if f.CheckAndUpdate(500) {
		t.Fatal("packet 500 replay must be rejected")
	}
	if f.CheckAndUpdate(372) {
		t.Fatal("packet 372 (distance 128) must be rejected")
	}
	if !f.CheckAndUpdate(373) {
		t.Fatal("unseen packet 373 (distance 127) should be accepted")
	}

	// High uint64 values near MaxUint64 must not overflow window bounds check.
	fHigh := NewSlidingWindowFilter(64)
	if !fHigh.CheckAndUpdate(math.MaxUint64 - 5) {
		t.Fatal("high packet ID should be accepted")
	}
	if fHigh.CheckAndUpdate(math.MaxUint64 - 5) {
		t.Fatal("high packet ID replay must be rejected")
	}
	if !fHigh.CheckAndUpdate(math.MaxUint64) {
		t.Fatal("MaxUint64 packet ID should be accepted")
	}
	if fHigh.CheckAndUpdate(math.MaxUint64) {
		t.Fatal("MaxUint64 replay must be rejected")
	}
	if fHigh.CheckAndUpdate(math.MaxUint64 - 5) {
		t.Fatal("previous high packet ID replay must be rejected")
	}
	if !fHigh.CheckAndUpdate(math.MaxUint64 - 1) {
		t.Fatal("unseen MaxUint64-1 should be accepted")
	}
}

func TestSalsaStreamCipherDoesNotClobberPastLenDst(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, 32)
	iv := []byte{1, 2, 3, 4, 5, 6, 7, 8}

	// Single-shot reference ciphertext.
	refEnc, err := newSalsa20Stream(key, iv, Encrypt)
	if err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte("0123456789abcdef"), 10) // 160 bytes
	want := make([]byte, len(plain))
	refEnc.XORKeyStream(want, plain)

	// Piecewise encryption with unaligned sizes into sub-slices whose cap >> len.
	enc, err := newSalsa20Stream(key, iv, Encrypt)
	if err != nil {
		t.Fatal(err)
	}
	chunks := []int{7, 13, 60, 1, 79} // crosses multiple 64-byte blocks with non-zero padLen
	var got []byte
	off := 0
	for _, sz := range chunks {
		backing := bytes.Repeat([]byte{0xAA}, sz+128)
		dst := backing[:sz]
		enc.XORKeyStream(dst, plain[off:off+sz])
		// Every sentinel byte past len(dst) must remain completely untouched.
		for i := sz; i < len(backing); i++ {
			if backing[i] != 0xAA {
				t.Fatalf("chunk size %d (off=%d): XORKeyStream clobbered backing[%d]=%#x past len(dst)", sz, off, i, backing[i])
			}
		}
		got = append(got, dst...)
		off += sz
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("piecewise salsa20 output does not match single-shot reference")
	}

	// Also test in-place decryption with unaligned chunks.
	dec, err := newSalsa20Stream(key, iv, Decrypt)
	if err != nil {
		t.Fatal(err)
	}
	buf := append([]byte(nil), got...)
	off = 0
	for _, sz := range []int{5, 64, 19, 72} {
		dec.XORKeyStream(buf[off:off+sz], buf[off:off+sz])
		off += sz
	}
	if !bytes.Equal(buf, plain) {
		t.Fatalf("in-place piecewise salsa20 decrypt mismatch")
	}
}
