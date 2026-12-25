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

func TestHmacIntoZeroAllocs(t *testing.T) {
	key := []byte("short-key-for-ssr-hmac")
	msg := []byte("payload-frame-header-bytes")
	// Warm pools before measuring steady-state allocations.
	var dst [20]byte
	_ = HmacMD5Into(dst[:0], key, msg)
	_ = HmacSHA1Into(dst[:0], key, msg)

	if allocs := testing.AllocsPerRun(100, func() {
		var buf [20]byte
		_ = HmacMD5Into(buf[:0], key, msg)
	}); allocs != 0 {
		t.Fatalf("HmacMD5Into allocated %.1f times per call, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		var buf [20]byte
		_ = HmacSHA1Into(buf[:0], key, msg)
	}); allocs != 0 {
		t.Fatalf("HmacSHA1Into allocated %.1f times per call, want 0", allocs)
	}
}
