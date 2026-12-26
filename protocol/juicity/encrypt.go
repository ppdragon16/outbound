package juicity

import (
	"crypto/cipher"
	"io"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/pool"
)

func createJuicityCipher(masterKey []byte, salt []byte, cipherConf *ciphers.CipherConf) (cipher.AEAD, error) {
	if cipherConf.KeyLen <= 32 {
		var subKeyBuf [32]byte
		subKey := subKeyBuf[:cipherConf.KeyLen]
		defer clear(subKey)
		ciphers.FastHKDFSHA1(masterKey, salt, ciphers.JuicityReusedInfo, subKey)
		return cipherConf.NewCipher(subKey)
	}
	subKey := pool.GetBuffer(cipherConf.KeyLen)
	defer func() {
		clear(subKey)
		pool.PutBuffer(subKey)
	}()
	ciphers.FastHKDFSHA1(masterKey, salt, ciphers.JuicityReusedInfo, subKey)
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
