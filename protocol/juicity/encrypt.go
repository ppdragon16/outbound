package juicity

import (
	"crypto/cipher"
	"crypto/sha1"
	"io"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/pool"
)

var (
	hkdfCounter1 = [1]byte{0x01}
	hkdfCounter2 = [1]byte{0x02}
)

// fastHKDFSHA1 computes HKDF-SHA1 and fills out in-place.
// Assumes len(out) <= 40 (sufficient for SS key sizes).
func fastHKDFSHA1(secret, salt, info, out []byte) {
	// 1. Extract: PRK = HMAC-SHA1(salt, secret)
	var prk [sha1.Size]byte
	defer clear(prk[:])
	computeHMACSHA1(salt, prk[:], secret)

	// 2. Expand T(1) = HMAC-SHA1(PRK, info + 0x01)
	var t1 [sha1.Size]byte
	defer clear(t1[:])
	computeHMACSHA1(prk[:], t1[:], info, hkdfCounter1[:])
	n := copy(out, t1[:])

	// 3. If more bytes needed (e.g. AES-256 needs 32 bytes)
	if n < len(out) {
		// T(2) = HMAC-SHA1(PRK, T(1) + info + 0x02)
		computeHMACSHA1(prk[:], out[n:], t1[:], info, hkdfCounter2[:])
	}
}

// computeHMACSHA1 computes RFC 2104 HMAC-SHA1 using stack [256]byte + sha1.Sum
// for zero heap allocations on standard Juicity key/salt lengths.
func computeHMACSHA1(key []byte, out []byte, data ...[]byte) {
	var k0 [64]byte
	if len(key) > 64 {
		s := sha1.Sum(key)
		copy(k0[:], s[:])
	} else {
		copy(k0[:], key)
	}

	totalLen := 64
	for _, d := range data {
		totalLen += len(d)
	}

	var innerHash [sha1.Size]byte
	if totalLen <= 256 {
		var buf [256]byte
		for i := range 64 {
			buf[i] = k0[i] ^ 0x36
		}
		off := 64
		for _, d := range data {
			off += copy(buf[off:], d)
		}
		innerHash = sha1.Sum(buf[:off])
		clear(buf[:off])
	} else {
		inner := sha1.New()
		var ipad [64]byte
		for i := range 64 {
			ipad[i] = k0[i] ^ 0x36
		}
		inner.Write(ipad[:])
		for _, d := range data {
			inner.Write(d)
		}
		inner.Sum(innerHash[:0])
		clear(ipad[:])
	}

	var outerBuf [64 + sha1.Size]byte
	for i := range 64 {
		outerBuf[i] = k0[i] ^ 0x5c
	}
	copy(outerBuf[64:], innerHash[:])
	outerHash := sha1.Sum(outerBuf[:])
	copy(out, outerHash[:])

	clear(k0[:])
	clear(innerHash[:])
	clear(outerBuf[:])
}

func createJuicityCipher(masterKey []byte, salt []byte, cipherConf *ciphers.CipherConf) (cipher.AEAD, error) {
	if cipherConf.KeyLen <= 32 {
		var subKeyBuf [32]byte
		subKey := subKeyBuf[:cipherConf.KeyLen]
		defer clear(subKey)
		fastHKDFSHA1(masterKey, salt, ciphers.JuicityReusedInfo, subKey)
		return cipherConf.NewCipher(subKey)
	}
	subKey := pool.GetBuffer(cipherConf.KeyLen)
	defer func() {
		clear(subKey)
		pool.PutBuffer(subKey)
	}()
	fastHKDFSHA1(masterKey, salt, ciphers.JuicityReusedInfo, subKey)
	return cipherConf.NewCipher(subKey)
}

// encryptJuicityUDP encrypts plaintext with AEAD, prepending salt.
// Returns a buffer from pool that MUST be returned via pool.PutBuffer.
func encryptJuicityUDP(masterKey []byte, plaintext []byte, salt []byte, cipherConf *ciphers.CipherConf) ([]byte, error) {
	buf := pool.GetBuffer(cipherConf.SaltLen + len(plaintext) + cipherConf.TagLen)
	copy(buf, salt)

	ciph, err := createJuicityCipher(masterKey, salt, cipherConf)
	if err != nil {
		pool.PutBuffer(buf)
		return nil, err
	}
	ciph.Seal(buf[cipherConf.SaltLen:cipherConf.SaltLen], ciphers.ZeroNonce[:cipherConf.NonceLen], plaintext, nil)
	return buf, nil
}

// decryptJuicityUDP decrypts shadowBytes in-place.
func decryptJuicityUDP(masterKey []byte, shadowBytes []byte, cipherConf *ciphers.CipherConf) ([]byte, error) {
	if len(shadowBytes) < cipherConf.SaltLen {
		return nil, io.ErrUnexpectedEOF
	}
	ciph, err := createJuicityCipher(masterKey, shadowBytes[:cipherConf.SaltLen], cipherConf)
	if err != nil {
		return nil, err
	}
	return ciph.Open(shadowBytes[:0], ciphers.ZeroNonce[:cipherConf.NonceLen], shadowBytes[cipherConf.SaltLen:], nil)
}
