package common

import (
	"crypto/md5"
	"crypto/sha1"
	"hash"
	"sync"

	"github.com/daeuniverse/outbound/pool"
)

type hmacScratch struct {
	h     hash.Hash
	kPad  [64]byte
	ipad  [64]byte
	inner [20]byte
	out   [20]byte
}

var (
	md5HmacPool  = sync.Pool{New: func() any { return &hmacScratch{h: md5.New()} }}
	sha1HmacPool = sync.Pool{New: func() any { return &hmacScratch{h: sha1.New()} }}
)

// hmacInto computes RFC 2104 HMAC using a pooled 64-byte-block hash and scratch
// buffers, copying the digest into dst[:0] so neither internal scratch arrays nor
// caller stack buffers escape through the hash.Hash interface.
func hmacInto(p *sync.Pool, dst, key, data []byte) []byte {
	s := p.Get().(*hmacScratch)
	h := s.h
	h.Reset()
	clear(s.kPad[:])
	if len(key) > 64 {
		h.Write(key)
		h.Sum(s.kPad[:0])
		h.Reset()
	} else {
		copy(s.kPad[:], key)
	}
	for i := range s.kPad {
		s.ipad[i] = s.kPad[i] ^ 0x36
	}
	h.Write(s.ipad[:])
	h.Write(data)
	innerSum := h.Sum(s.inner[:0])
	h.Reset()
	for i := range s.kPad {
		s.kPad[i] ^= 0x5c
	}
	h.Write(s.kPad[:])
	h.Write(innerSum)
	sum := h.Sum(s.out[:0])
	dst = append(dst[:0], sum...)
	clear(s.kPad[:])
	clear(s.ipad[:])
	clear(s.inner[:])
	clear(s.out[:])
	h.Reset()
	p.Put(s)
	return dst
}

func HmacMD5Into(dst, key, data []byte) []byte {
	return hmacInto(&md5HmacPool, dst, key, data)[:16]
}

func HmacSHA1Into(dst, key, data []byte) []byte {
	return hmacInto(&sha1HmacPool, dst, key, data)[:20]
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
