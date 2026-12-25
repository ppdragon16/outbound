package common

import (
	"crypto/md5"
	"crypto/sha1"
	"hash"
	"sync"

	"github.com/daeuniverse/outbound/pool"
)

var (
	md5HashPool  = sync.Pool{New: func() any { return md5.New() }}
	sha1HashPool = sync.Pool{New: func() any { return sha1.New() }}
)

// hmacInto computes RFC 2104 HMAC using a pooled 64-byte-block hash into dst[:0],
// eliminating hmac.New's per-call heap allocations on hot packet framing paths.
func hmacInto(p *sync.Pool, dst, key, data []byte) []byte {
	h := p.Get().(hash.Hash)
	h.Reset()
	var kPad [64]byte
	if len(key) > 64 {
		h.Write(key)
		h.Sum(kPad[:0])
		h.Reset()
	} else {
		copy(kPad[:], key)
	}
	var ipad [64]byte
	for i := range kPad {
		ipad[i] = kPad[i] ^ 0x36
	}
	h.Write(ipad[:])
	h.Write(data)
	var inner [20]byte
	innerSum := h.Sum(inner[:0])
	h.Reset()
	for i := range kPad {
		kPad[i] ^= 0x5c
	}
	h.Write(kPad[:])
	h.Write(innerSum)
	out := h.Sum(dst[:0])
	h.Reset()
	p.Put(h)
	return out
}

func HmacMD5Into(dst, key, data []byte) []byte {
	return hmacInto(&md5HashPool, dst, key, data)[:16]
}

func HmacSHA1Into(dst, key, data []byte) []byte {
	return hmacInto(&sha1HashPool, dst, key, data)[:20]
}

func HmacMD5(key []byte, data []byte) []byte {
	var out [16]byte
	return HmacMD5Into(out[:0], key, data)
}

func HmacSHA1(key []byte, data []byte) []byte {
	var out [20]byte
	return HmacSHA1Into(out[:0], key, data)
}

func MD5Sum(d []byte) []byte {
	h := md5.New()
	h.Write(d)
	return h.Sum(nil)
}

func SHA1Sum(d []byte) []byte {
	h := sha1.New()
	h.Write(d)
	return h.Sum(nil)
}

func EVPBytesToKey(password string, keyLen int) (key []byte) {
	const md5Len = 16

	cnt := (keyLen-1)/md5Len + 1
	m := make([]byte, cnt*md5Len)
	copy(m, MD5Sum([]byte(password)))

	// Repeatedly call md5 until bytes generated is enough.
	// Each call to md5 uses data: prev md5 sum + password.
	d := pool.GetBuffer(md5Len + len(password))
	defer pool.PutBuffer(d)
	start := 0
	for i := 1; i < cnt; i++ {
		start += md5Len
		copy(d, m[start-md5Len:start])
		copy(d[md5Len:], password)
		copy(m[start:], MD5Sum(d))
	}
	return m[:keyLen]
}
