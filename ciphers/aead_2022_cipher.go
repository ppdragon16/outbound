package ciphers

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

type CipherConf2022 struct {
	KeyLen         int
	SaltLen        int
	NonceLen       int
	TagLen         int
	NewCipher      func(key []byte) (cipher.AEAD, error)
	NewBlockCipher func(key []byte) (cipher.Block, error)
	kind           aeadKind
}

// NewAEAD constructs the AEAD directly without indirect function-field dispatch
// so callers passing stack-allocated subkeys avoid heap escapes.
func (c *CipherConf2022) NewAEAD(key []byte) (cipher.AEAD, error) {
	switch c.kind {
	case aeadKindGCM:
		return NewGcm(key)
	case aeadKindChaCha20Poly1305:
		return chacha20poly1305.New(key)
	default:
		return nil, fmt.Errorf("ciphers: unsupported 2022 AEAD kind %d", c.kind)
	}
}

// NewUDPAEAD returns the direct PSK-keyed UDP AEAD for SIP022 ciphers that do
// not use an AES separate header (2022-blake3-chacha20-poly1305 uses XChaCha20-Poly1305).
// It returns (nil, nil) for AES-2022 ciphers.
func (c *CipherConf2022) NewUDPAEAD(key []byte) (cipher.AEAD, error) {
	if c.kind == aeadKindChaCha20Poly1305 {
		return chacha20poly1305.NewX(key)
	}
	return nil, nil
}

const (
	// Timestamp tolerance
	TimestampTolerance = 30 * time.Second
)

var (
	Aead2022CiphersConf = map[string]*CipherConf2022{
		"2022-blake3-aes-256-gcm":       {KeyLen: 32, SaltLen: 32, NonceLen: 12, TagLen: 16, NewCipher: NewGcm, NewBlockCipher: aes.NewCipher, kind: aeadKindGCM},
		"2022-blake3-aes-128-gcm":       {KeyLen: 16, SaltLen: 16, NonceLen: 12, TagLen: 16, NewCipher: NewGcm, NewBlockCipher: aes.NewCipher, kind: aeadKindGCM},
		"2022-blake3-chacha20-poly1305": {KeyLen: 32, SaltLen: 32, NonceLen: 12, TagLen: 16, NewCipher: chacha20poly1305.New, NewBlockCipher: nil, kind: aeadKindChaCha20Poly1305},
	}
)

// ValidateBase64PSK validates that the PSK is a valid base64 string with correct length
func ValidateBase64PSK(pskBase64 string, expectedKeyLen int) ([]byte, error) {
	if pskBase64 == "" {
		return nil, fmt.Errorf("PSK cannot be empty for SIP022 methods")
	}

	psk, err := base64.StdEncoding.DecodeString(pskBase64)
	if err != nil {
		return nil, fmt.Errorf("PSK must be valid base64 for SIP022 methods: %w", err)
	}

	if len(psk) != expectedKeyLen {
		return nil, fmt.Errorf("PSK length must be %d bytes for this method, got %d", expectedKeyLen, len(psk))
	}

	return psk, nil
}

// SlidingWindowFilter implements a bit-level sliding window filter for packet ID replay protection.
type SlidingWindowFilter struct {
	window      []uint64
	windowSize  int
	latest      uint64
	initialized bool
	mutex       sync.Mutex
}

// NewSlidingWindowFilter creates a new sliding window filter tracking windowSize packet IDs.
func NewSlidingWindowFilter(windowSize int) *SlidingWindowFilter {
	if windowSize <= 0 {
		windowSize = 64
	}
	numWords := (windowSize + 63) / 64
	return &SlidingWindowFilter{
		window:     make([]uint64, numWords),
		windowSize: windowSize,
	}
}

// CheckAndUpdate checks if the packet ID is valid (not replayed and within window) and marks it seen.
func (f *SlidingWindowFilter) CheckAndUpdate(packetID uint64) bool {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	if !f.initialized {
		f.initialized = true
		f.latest = packetID
		f.window[0] = 1
		return true
	}

	// Packet ID advances the window head.
	if packetID > f.latest {
		shift := packetID - f.latest
		if shift >= uint64(f.windowSize) {
			clear(f.window)
		} else {
			wordShift := int(shift / 64)
			bitShift := uint(shift % 64)
			// Distance 0 (latest) lives at word 0 bit 0; advancing latest by shift
			// increases every existing packet's distance by shift (shift toward higher bit indices).
			for i := len(f.window) - 1; i >= 0; i-- {
				var v uint64
				if src := i - wordShift; src >= 0 {
					v = f.window[src] << bitShift
					if bitShift > 0 && src-1 >= 0 {
						v |= f.window[src-1] >> (64 - bitShift)
					}
				}
				f.window[i] = v
			}
		}
		f.window[0] |= 1
		f.latest = packetID
		return true
	}

	// Packet ID is at or behind latest; check window bounds without uint64 overflow.
	diff := f.latest - packetID
	if diff >= uint64(f.windowSize) {
		return false
	}

	wordIndex := int(diff / 64)
	bitIndex := uint(diff % 64)
	mask := uint64(1) << bitIndex

	if f.window[wordIndex]&mask != 0 {
		return false
	}

	f.window[wordIndex] |= mask
	return true
}
