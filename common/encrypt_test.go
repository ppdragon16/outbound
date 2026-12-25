package common

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"testing"
)

func TestHmacIntoMatchesStdlib(t *testing.T) {
	keys := [][]byte{
		{},
		[]byte("short-key"),
		bytes.Repeat([]byte("k"), 64),
		bytes.Repeat([]byte("long-key-"), 12), // > 64 bytes
	}
	msg := []byte("hello shadow-socks-r hmac round15")

	for _, key := range keys {
		wantMD5 := hmac.New(md5.New, key)
		wantMD5.Write(msg)
		var buf [20]byte
		gotMD5 := HmacMD5Into(buf[:0], key, msg)
		if !bytes.Equal(gotMD5, wantMD5.Sum(nil)) {
			t.Fatalf("HmacMD5Into mismatch for key len %d", len(key))
		}

		wantSHA1 := hmac.New(sha1.New, key)
		wantSHA1.Write(msg)
		gotSHA1 := HmacSHA1Into(buf[:0], key, msg)
		if !bytes.Equal(gotSHA1, wantSHA1.Sum(nil)) {
			t.Fatalf("HmacSHA1Into mismatch for key len %d", len(key))
		}
	}
}
