package vmess

import (
	"bytes"
	"testing"
)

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
	}
	for i, path := range cases {
		want := KDF(key, path...)
		var got [32]byte
		kdfInto(&got, key, path...)
		if !bytes.Equal(got[:], want) {
			t.Fatalf("case %d: kdfInto=%x, want=%x", i, got, want)
		}
	}
}
