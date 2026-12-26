package shadowsocks

import (
	"crypto/cipher"

	"github.com/daeuniverse/outbound/ciphers"
)

var ShadowsocksReusedInfo = []byte("ss-subkey")

func CreateCipher(masterKey []byte, salt []byte, cipherConf *ciphers.CipherConf) (cipher.AEAD, error) {
	// 1. 栈分配 subKey 空间 (16 或 32 字节)
	var subKeyBuf [32]byte
	subKey := subKeyBuf[:len(masterKey)]
	defer clear(subKey)

	// 2. 调用零分配 HKDF 填充 subKey
	ciphers.FastHKDFSHA1(masterKey, salt, ShadowsocksReusedInfo, subKey)

	// 3. 创建 AEAD 对象 (直接分发避免 subKeyBuf 逃逸)
	return cipherConf.NewAEAD(subKey)
}
