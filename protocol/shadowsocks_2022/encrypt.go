package shadowsocks_2022

import (
	"crypto/cipher"
	"fmt"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/pool"
)

var (
	Shadowsocks2022ReusedInfo         = "shadowsocks 2022 session subkey"
	Shadowsocks2022IdentityHeaderInfo = "shadowsocks 2022 identity subkey"
)

func GenerateSubKey(psk []byte, salt []byte, context string, subKeyBuf []byte) []byte {
	pskLen := len(psk)
	saltLen := len(salt)
	totalLen := pskLen + saltLen

	if totalLen <= 128 && len(subKeyBuf) <= 64 {
		var cv *[8]uint32
		switch context {
		case Shadowsocks2022ReusedInfo:
			cv = &sessionSubkeyCV
		case Shadowsocks2022IdentityHeaderInfo:
			cv = &identitySubkeyCV
		}
		if cv != nil {
			var bufStack [128]byte
			copy(bufStack[:], psk)
			copy(bufStack[pskLen:], salt)
			deriveKeyFast(subKeyBuf, cv, bufStack[:totalLen])
			return subKeyBuf
		}
	}
	buf := pool.GetBuffer(totalLen)
	copy(buf, psk)
	copy(buf[pskLen:], salt)
	DeriveKey(subKeyBuf, context, buf)
	pool.PutBuffer(buf)
	return subKeyBuf
}

func CreateCipher(masterKey []byte, salt []byte, cipherConf *ciphers.CipherConf2022) (cipher cipher.AEAD, err error) {
	if cipherConf.KeyLen > 32 {
		return nil, fmt.Errorf("unsupported key length: %d", cipherConf.KeyLen)
	}
	if totalLen := len(masterKey) + len(salt); totalLen <= 128 {
		var subKeyBuf [32]byte
		subKey := subKeyBuf[:cipherConf.KeyLen]
		defer clear(subKey)
		var bufStack [128]byte
		copy(bufStack[:], masterKey)
		copy(bufStack[len(masterKey):], salt)
		deriveKeyFast(subKey, &sessionSubkeyCV, bufStack[:totalLen])
		return cipherConf.NewAEAD(subKey)
	}
	buf := pool.GetBuffer(len(masterKey) + len(salt))
	copy(buf, masterKey)
	copy(buf[len(masterKey):], salt)
	subKey := pool.GetBuffer(cipherConf.KeyLen)
	DeriveKey(subKey, Shadowsocks2022ReusedInfo, buf)
	pool.PutBuffer(buf)
	defer func() {
		clear(subKey)
		pool.PutBuffer(subKey)
	}()
	return cipherConf.NewAEAD(subKey)
}
