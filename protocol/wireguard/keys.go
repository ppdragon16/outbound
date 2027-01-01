package wireguard

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/curve25519"
)

const KeySize = 32

var (
	ErrInvalidKey       = errors.New("wireguard: invalid key")
	ErrInvalidPublicKey = errors.New("wireguard: low-order public key")
)

// Key holds a 32-byte Curve25519 key or preshared key.
type Key [KeySize]byte

// ParseKey decodes a 32-byte key from standard/raw/URL base64 (normalizing
// spaces to '+' for query-decoded values) or 64-character hex.
func ParseKey(s string) (Key, error) {
	var k Key
	s = strings.TrimSpace(s)
	if s == "" {
		return k, ErrInvalidKey
	}
	if len(s) == KeySize*2 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == KeySize {
			copy(k[:], b)
			return k, nil
		}
	}
	norm := strings.ReplaceAll(s, " ", "+")
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		b, err := enc.DecodeString(norm)
		if err == nil && len(b) == KeySize {
			copy(k[:], b)
			return k, nil
		}
	}
	return k, fmt.Errorf("%w: must be 32-byte base64 or 64-char hex", ErrInvalidKey)
}

func (k Key) Base64() string {
	return base64.StdEncoding.EncodeToString(k[:])
}

func (k Key) Hex() string {
	return hex.EncodeToString(k[:])
}

func (k Key) IsZero() bool {
	var zero Key
	return subtle.ConstantTimeCompare(k[:], zero[:]) == 1
}

// GeneratePrivateKey generates a clamped Curve25519 private key (RFC 7748).
func GeneratePrivateKey() (Key, error) {
	var k Key
	if _, err := rand.Read(k[:]); err != nil {
		return k, err
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return k, nil
}

// PublicKey derives the Curve25519 public key corresponding to priv.
func PublicKey(priv Key) Key {
	var pub Key
	curve25519.ScalarBaseMult((*[32]byte)(&pub), (*[32]byte)(&priv))
	return pub
}

// SharedSecret computes X25519(priv, pub) and rejects all-zero outputs.
func SharedSecret(priv, pub Key) (Key, error) {
	var out Key
	b, err := curve25519.X25519(priv[:], pub[:])
	if err != nil {
		return out, ErrInvalidPublicKey
	}
	copy(out[:], b)
	if out.IsZero() {
		return Key{}, ErrInvalidPublicKey
	}
	return out, nil
}

func zeroBytes(b []byte) {
	clear(b)
}
