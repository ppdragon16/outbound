package shadowsocks

import (
	"crypto/cipher"
	"crypto/sha1"

	"github.com/daeuniverse/outbound/ciphers"
)

var (
	ShadowsocksReusedInfo = []byte("ss-subkey")
	hkdfCounter1          = [1]byte{0x01}
	hkdfCounter2          = [1]byte{0x02}
)

func CreateCipher(masterKey []byte, salt []byte, cipherConf *ciphers.CipherConf) (cipher.AEAD, error) {
	// 1. 栈分配 subKey 空间 (16 或 32 字节)
	var subKeyBuf [32]byte
	subKey := subKeyBuf[:len(masterKey)]
	defer clear(subKey)

	// 2. 调用零分配 HKDF 填充 subKey
	fastHKDFSHA1(masterKey, salt, ShadowsocksReusedInfo, subKey)

	// 3. 创建 AEAD 对象
	return cipherConf.NewCipher(subKey)
}

// fastHKDFSHA1 计算 HKDF-SHA1 并在 out 中原地填充。
// 假设 out 长度 <= 40 (SS 场景下足够)。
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

	// 3. 如果需要更多长度 (例如 AES-256 需要 32 字节)
	if n < len(out) {
		// T(2) = HMAC-SHA1(PRK, T(1) + info + 0x02)
		computeHMACSHA1(prk[:], out[n:], t1[:], info, hkdfCounter2[:])
	}
}

// computeHMACSHA1 computes RFC 2104 HMAC-SHA1 using stack buffers and sha1.Sum
// for zero heap allocations on typical SS key/salt sizes (<= 192B data).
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
