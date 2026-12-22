package proto

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestAuthChainADecodeUninitializedReturnsErrorNotPanic(t *testing.T) {
	p := NewAuthChainA()
	if _, _, err := p.Decode([]byte{1, 2, 3, 4, 5, 6, 7, 8}); err == nil {
		t.Fatal("expected error from uninitialized authChainA.Decode, got nil")
	}
}

func TestAuthSHA1v4PackDataDoesNotLeakPriorPlaintextInPadding(t *testing.T) {
	a := &authSHA1v4{}
	secret := bytes.Repeat([]byte{0xAA}, 1500)
	_ = a.packData(secret)

	// Reusing packScratch for a small payload produces up to 1024B padding;
	// padding bytes must never retain prior plaintext bytes (0xAA).
	small := bytes.Repeat([]byte{0x55}, 16)
	checkedPadding := false
	for range 32 {
		pkt := a.packData(small)
		var padStart, randLen int
		if pkt[4] == 0xFF {
			randLen = int(binary.BigEndian.Uint16(pkt[5:7]))
			padStart = 7
		} else {
			randLen = int(pkt[4])
			padStart = 5
		}
		padEnd := 4 + randLen
		if padEnd > padStart {
			checkedPadding = true
			for i := padStart; i < padEnd; i++ {
				if pkt[i] != 0 {
					t.Fatalf("packData padding byte[%d] = 0x%02x (leaked prior scratch data), want 0x00", i, pkt[i])
				}
			}
		}
	}
	if !checkedPadding {
		t.Fatal("did not observe any non-empty padding across 32 iterations")
	}
}
