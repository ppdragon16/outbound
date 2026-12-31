package vmess

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"hash"
	"testing"
)

type refHMACCreator struct {
	parent *refHMACCreator
	value  []byte
}

func (h *refHMACCreator) Create() hash.Hash {
	if h.parent == nil {
		return hmac.New(sha256.New, h.value)
	}
	return hmac.New(h.parent.Create, h.value)
}

func referenceKDF(key []byte, path ...[]byte) []byte {
	c := &refHMACCreator{value: []byte(KDFSaltConstVMessAEADKDF)}
	for _, v := range path {
		c = &refHMACCreator{value: v, parent: c}
	}
	h := c.Create()
	h.Write(key)
	return h.Sum(nil)
}

func TestKdfIntoMatchesKDF(t *testing.T) {
	key := []byte("0123456789abcdef")
	longSalt := bytes.Repeat([]byte{0xab}, 100)
	cases := [][][]byte{
		nil,
		{[]byte(KDFSaltConstAuthIDEncryptionKey)},
		{[]byte(KDFSaltConstVMessHeaderPayloadAEADKey), []byte("eauthid-16-bytes"), []byte("nonce-8b")},
		{[]byte(KDFSaltConstVMessHeaderPayloadAEADIV), []byte("eauthid-16-bytes"), []byte("nonce-8b")},
		{longSalt, []byte("layer2")},
		{[]byte("l1"), longSalt, []byte("l3")},
		{[]byte("l1"), []byte("l2"), []byte("l3"), []byte("l4"), []byte("l5")},
	}
	for i, path := range cases {
		want := referenceKDF(key, path...)
		var got [32]byte
		kdfInto(&got, key, path...)
		if !bytes.Equal(got[:], want) {
			t.Fatalf("case %d: kdfInto=%x, want=%x", i, got, want)
		}
		if gotSlice := KDF(key, path...); !bytes.Equal(gotSlice, want) {
			t.Fatalf("case %d: KDF=%x, want=%x", i, gotSlice, want)
		}
	}

	eauth := []byte("eauthid-16-bytes")
	nonce := []byte("nonce-8b")
	var out [32]byte
	// Warm pool.
	kdfInto(&out, key, kdfSaltVMessHeaderPayloadAEADKey, eauth, nonce)
	allocs := testing.AllocsPerRun(50, func() {
		kdfInto(&out, key, kdfSaltVMessHeaderPayloadAEADKey, eauth, nonce)
	})
	if allocs != 0 {
		t.Fatalf("kdfInto allocs = %.1f, want 0", allocs)
	}
}
