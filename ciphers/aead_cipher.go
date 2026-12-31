package ciphers

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

type aeadKind uint8

const (
	aeadKindGCM aeadKind = iota + 1
	aeadKindChaCha20Poly1305
	aeadKindXChaCha20Poly1305
)

type CipherConf struct {
	KeyLen    int
	SaltLen   int
	NonceLen  int
	TagLen    int
	NewCipher func(key []byte) (cipher.AEAD, error)
	kind      aeadKind
}

// NewAEAD constructs the AEAD directly without indirect function-field dispatch
// so callers passing stack-allocated subkeys avoid heap escapes.
func (c *CipherConf) NewAEAD(key []byte) (cipher.AEAD, error) {
	switch c.kind {
	case aeadKindGCM:
		return NewGcm(key)
	case aeadKindChaCha20Poly1305:
		return chacha20poly1305.New(key)
	case aeadKindXChaCha20Poly1305:
		return chacha20poly1305.NewX(key)
	default:
		return nil, fmt.Errorf("ciphers: unsupported AEAD kind %d", c.kind)
	}
}

const (
	MaxNonceSize = 24
)

var (
	AeadCiphersConf = map[string]*CipherConf{
		"xchacha20-ietf-poly1305": {KeyLen: 32, SaltLen: 32, NonceLen: 24, TagLen: 16, NewCipher: chacha20poly1305.NewX, kind: aeadKindXChaCha20Poly1305},
		"chacha20-ietf-poly1305":  {KeyLen: 32, SaltLen: 32, NonceLen: 12, TagLen: 16, NewCipher: chacha20poly1305.New, kind: aeadKindChaCha20Poly1305},
		"chacha20-poly1305":       {KeyLen: 32, SaltLen: 32, NonceLen: 12, TagLen: 16, NewCipher: chacha20poly1305.New, kind: aeadKindChaCha20Poly1305},
		"aes-256-gcm":             {KeyLen: 32, SaltLen: 32, NonceLen: 12, TagLen: 16, NewCipher: NewGcm, kind: aeadKindGCM},
		"aes-192-gcm":             {KeyLen: 24, SaltLen: 24, NonceLen: 12, TagLen: 16, NewCipher: NewGcm, kind: aeadKindGCM},
		"aes-128-gcm":             {KeyLen: 16, SaltLen: 16, NonceLen: 12, TagLen: 16, NewCipher: NewGcm, kind: aeadKindGCM},
	}
	ZeroNonce         [MaxNonceSize]byte
	JuicityReusedInfo = []byte("juicity-reused-info")
)

func NewGcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
