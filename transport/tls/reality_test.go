package tls

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"testing"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/hkdf"
)

func mustGenerateX25519Key(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate x25519 key: %v", err)
	}
	return key
}

func TestRealityECDHEKeyPrefersKeyShareKeysEcdhe(t *testing.T) {
	key := mustGenerateX25519Key(t)
	state := &utls.PubClientHandshakeState{
		State13: utls.TLS13OnlyState{
			KeyShareKeys: &utls.KeySharePrivateKeys{
				Ecdhe: key,
			},
		},
	}

	if got := realityECDHEKey(state); got != key {
		t.Fatalf("expected key from KeyShareKeys.Ecdhe")
	}
}

func TestRealityECDHEKeyFallsBackToMlkemEcdhe(t *testing.T) {
	key := mustGenerateX25519Key(t)
	state := &utls.PubClientHandshakeState{
		State13: utls.TLS13OnlyState{
			KeyShareKeys: &utls.KeySharePrivateKeys{
				MlkemEcdhe: key,
			},
		},
	}

	if got := realityECDHEKey(state); got != key {
		t.Fatalf("expected key from KeyShareKeys.MlkemEcdhe")
	}
}

func TestRealityECDHEKeyFallsBackToDeprecatedField(t *testing.T) {
	key := mustGenerateX25519Key(t)
	state := &utls.PubClientHandshakeState{
		State13: utls.TLS13OnlyState{
			EcdheKey: key,
		},
	}

	if got := realityECDHEKey(state); got != key {
		t.Fatalf("expected key from deprecated EcdheKey field")
	}
}

// A REALITY server opens the client auth payload with AES-GCM no matter
// which cipher suites the fingerprint offers. Regression: the client used to
// seal with ChaCha20-Poly1305 whenever the first recognized offered suite was
// not AES-GCM, which randomized fingerprints (fp=random, fp=randomized) hit on
// a fraction of dials; the server then answered "REALITY: processed invalid
// connection".
func TestRealitySealAuthUsesAESGCMRegardlessOfCipherSuites(t *testing.T) {
	authKey := make([]byte, 32)
	for i := range authKey {
		authKey[i] = byte(i + 1)
	}
	hello := &utls.PubClientHelloMsg{
		Raw:          make([]byte, 128),
		Random:       make([]byte, 32),
		SessionId:    make([]byte, 32),
		CipherSuites: []uint16{utls.TLS_CHACHA20_POLY1305_SHA256, utls.TLS_AES_128_GCM_SHA256},
	}
	for i := range hello.Random {
		hello.Random[i] = byte(0x40 + i)
	}
	// Client plaintext layout: [0:3] version, [3] reserved, [4:8] timestamp,
	// [8:16] short ID.
	hello.SessionId[0], hello.SessionId[1], hello.SessionId[2] = 1, 8, 10
	binary.BigEndian.PutUint32(hello.SessionId[4:], 0x11223344)
	copy(hello.SessionId[8:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	wantPayload := append([]byte(nil), hello.SessionId[:16]...)

	if err := realitySealAuth(hello, authKey); err != nil {
		t.Fatalf("seal REALITY auth: %v", err)
	}
	if !bytes.Equal(hello.Raw[39:71], hello.SessionId) {
		t.Fatal("sealed session ID was not copied into the raw ClientHello")
	}

	// Server side: lift the ciphertext out of the ClientHello, clear the
	// session ID in place, then open the payload with AES-128-GCM. The server
	// never consults the offered cipher suites.
	ciphertext := append([]byte(nil), hello.Raw[39:71]...)
	clear(hello.Raw[39:71])
	block, err := aes.NewCipher(authKey)
	if err != nil {
		t.Fatalf("build AES block: %v", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("build AES-GCM: %v", err)
	}
	got, err := aead.Open(nil, hello.Random[20:], ciphertext, hello.Raw)
	if err != nil {
		t.Fatalf("server could not open REALITY auth payload with AES-GCM: %v", err)
	}
	if !bytes.Equal(got, wantPayload) {
		t.Fatalf("auth payload mismatch: got %x want %x", got, wantPayload)
	}
}

func TestRealityDeriveAuthKeyMatchesHKDF(t *testing.T) {
	for i := range 8 {
		var shared [32]byte
		var salt [20]byte
		if _, err := rand.Read(shared[:]); err != nil {
			t.Fatalf("rand shared[%d]: %v", i, err)
		}
		if _, err := rand.Read(salt[:]); err != nil {
			t.Fatalf("rand salt[%d]: %v", i, err)
		}
		want := make([]byte, 32)
		if _, err := hkdf.New(sha256.New, shared[:], salt[:], []byte("REALITY")).Read(want); err != nil {
			t.Fatalf("stdlib hkdf[%d]: %v", i, err)
		}
		got, err := realityDeriveAuthKey(shared[:], salt[:])
		if err != nil {
			t.Fatalf("realityDeriveAuthKey[%d]: %v", i, err)
		}
		if !bytes.Equal(got[:], want) {
			t.Fatalf("vector %d mismatch: got %x want %x", i, got, want)
		}
	}
	// Empty salt edge case.
	shared := bytes.Repeat([]byte{0xab}, 32)
	want := make([]byte, 32)
	if _, err := hkdf.New(sha256.New, shared, nil, []byte("REALITY")).Read(want); err != nil {
		t.Fatalf("stdlib hkdf empty salt: %v", err)
	}
	got, err := realityDeriveAuthKey(shared, nil)
	if err != nil {
		t.Fatalf("realityDeriveAuthKey empty salt: %v", err)
	}
	if !bytes.Equal(got[:], want) {
		t.Fatalf("empty salt mismatch: got %x want %x", got, want)
	}
}

func TestRealityVerifyHMACSHA512MatchesStdlib(t *testing.T) {
	cases := []struct {
		keyLen int
		msgLen int
	}{
		{32, 32},
		{0, 32},
		{128, 32}, // exact block size
		{160, 32}, // fallback path > block size
		{32, 80},  // fallback path > sha512.Size
	}
	for _, tc := range cases {
		key := make([]byte, tc.keyLen)
		msg := make([]byte, tc.msgLen)
		if _, err := rand.Read(key); err != nil {
			t.Fatalf("rand key: %v", err)
		}
		if _, err := rand.Read(msg); err != nil {
			t.Fatalf("rand msg: %v", err)
		}
		h := hmac.New(sha512.New, key)
		h.Write(msg)
		want := h.Sum(nil)
		if !realityVerifyHMACSHA512(key, msg, want) {
			t.Fatalf("expected match for keyLen=%d msgLen=%d", tc.keyLen, tc.msgLen)
		}
		want[0] ^= 0xff
		if realityVerifyHMACSHA512(key, msg, want) {
			t.Fatalf("expected mismatch for flipped byte keyLen=%d msgLen=%d", tc.keyLen, tc.msgLen)
		}
	}
}
