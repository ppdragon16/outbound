package ciphers

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/md5"
	"crypto/rc4"
	"encoding/binary"
	"errors"
	"sync"

	"github.com/daeuniverse/outbound/common"
	rand "github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/pool"
	"github.com/dgryski/go-camellia"
	"github.com/dgryski/go-idea"
	"github.com/dgryski/go-rc2"
	"gitlab.com/yawning/chacha20.git"
	"golang.org/x/crypto/blowfish"
	"golang.org/x/crypto/cast5"
	"golang.org/x/crypto/salsa20/salsa"
)

var errEmptyPassword = errors.New("empty key")

type DecOrEnc int

const (
	Decrypt DecOrEnc = iota
	Encrypt
)

func newCTRStream(block cipher.Block, err error, key, iv []byte, doe DecOrEnc) (cipher.Stream, error) {
	if err != nil {
		return nil, err
	}
	return cipher.NewCTR(block, iv), nil
}

func newAESCTRStream(key, iv []byte, doe DecOrEnc) (cipher.Stream, error) {
	block, err := aes.NewCipher(key)
	return newCTRStream(block, err, key, iv, doe)
}

func newOFBStream(block cipher.Block, err error, key, iv []byte, doe DecOrEnc) (cipher.Stream, error) {
	if err != nil {
		return nil, err
	}
	return cipher.NewOFB(block, iv), nil
}

func newAESOFBStream(key, iv []byte, doe DecOrEnc) (cipher.Stream, error) {
	block, err := aes.NewCipher(key)
	return newOFBStream(block, err, key, iv, doe)
}

func newCFBStream(block cipher.Block, err error, key, iv []byte, doe DecOrEnc) (cipher.Stream, error) {
	if err != nil {
		return nil, err
	}
	if doe == Encrypt {
		return cipher.NewCFBEncrypter(block, iv), nil
	} else {
		return cipher.NewCFBDecrypter(block, iv), nil
	}
}

func newAESCFBStream(key, iv []byte, doe DecOrEnc) (cipher.Stream, error) {
	block, err := aes.NewCipher(key)
	return newCFBStream(block, err, key, iv, doe)
}

func newDESStream(key, iv []byte, doe DecOrEnc) (cipher.Stream, error) {
	block, err := des.NewCipher(key)
	return newCFBStream(block, err, key, iv, doe)
}

func newBlowFishStream(key, iv []byte, doe DecOrEnc) (cipher.Stream, error) {
	block, err := blowfish.NewCipher(key)
	return newCFBStream(block, err, key, iv, doe)
}

func newCast5Stream(key, iv []byte, doe DecOrEnc) (cipher.Stream, error) {
	block, err := cast5.NewCipher(key)
	return newCFBStream(block, err, key, iv, doe)
}

func newRC4MD5Stream(key, iv []byte, _ DecOrEnc) (cipher.Stream, error) {
	var buf [64]byte
	var tmp []byte
	if len(key)+len(iv) <= len(buf) {
		n := copy(buf[:], key)
		n += copy(buf[n:], iv)
		tmp = buf[:n]
	} else {
		tmp = make([]byte, 0, len(key)+len(iv))
		tmp = append(tmp, key...)
		tmp = append(tmp, iv...)
	}
	rc4key := md5.Sum(tmp)
	return rc4.NewCipher(rc4key[:])
}

func newChaCha20Stream(key, iv []byte, _ DecOrEnc) (cipher.Stream, error) {
	return chacha20.New(key, iv)
}

func newChacha20IETFStream(key, iv []byte, _ DecOrEnc) (cipher.Stream, error) {
	return chacha20.New(key, iv)
}

type salsaStreamCipher struct {
	nonce   [8]byte
	key     [32]byte
	counter uint64
}

func (c *salsaStreamCipher) XORKeyStream(dst, src []byte) {
	if len(src) == 0 {
		return
	}
	if len(dst) < len(src) {
		panic("crypto/cipher: output smaller than input")
	}

	var subNonce [16]byte
	copy(subNonce[:], c.nonce[:])

	// Handle any unaligned leading bytes in a stack block so we never touch
	// bytes beyond dst[:len(src)] (even when cap(dst) > len(dst)).
	if padLen := int(c.counter % 64); padLen != 0 {
		var block [64]byte
		n := min(len(src), 64-padLen)
		binary.LittleEndian.PutUint64(subNonce[len(c.nonce):], c.counter/64)
		copy(block[padLen:], src[:n])
		salsa.XORKeyStream(block[:padLen+n], block[:padLen+n], &subNonce, &c.key)
		copy(dst[:n], block[padLen:padLen+n])
		c.counter += uint64(n)
		dst = dst[n:]
		src = src[n:]
		if len(src) == 0 {
			return
		}
	}

	binary.LittleEndian.PutUint64(subNonce[len(c.nonce):], c.counter/64)
	salsa.XORKeyStream(dst[:len(src)], src, &subNonce, &c.key)
	c.counter += uint64(len(src))
}

func newSalsa20Stream(key, iv []byte, _ DecOrEnc) (cipher.Stream, error) {
	var c salsaStreamCipher
	copy(c.nonce[:], iv[:8])
	copy(c.key[:], key[:32])
	return &c, nil
}

func newCamelliaStream(key, iv []byte, doe DecOrEnc) (cipher.Stream, error) {
	block, err := camellia.New(key)
	return newCFBStream(block, err, key, iv, doe)
}

func newIdeaStream(key, iv []byte, doe DecOrEnc) (cipher.Stream, error) {
	block, err := idea.NewCipher(key)
	return newCFBStream(block, err, key, iv, doe)
}

func newRC2Stream(key, iv []byte, doe DecOrEnc) (cipher.Stream, error) {
	block, err := rc2.New(key, 16)
	return newCFBStream(block, err, key, iv, doe)
}

func newRC4Stream(key, iv []byte, doe DecOrEnc) (cipher.Stream, error) {
	return rc4.NewCipher(key)
}

func newSeedStream(key, iv []byte, doe DecOrEnc) (cipher.Stream, error) {
	// TODO: SEED block cipher implementation is required
	block, err := rc2.New(key, 16)
	return newCFBStream(block, err, key, iv, doe)
}

type NoneStream struct {
	cipher.Stream
}

func (*NoneStream) XORKeyStream(dst, src []byte) {
	copy(dst, src)
}

var noneStreamSingleton cipher.Stream = new(NoneStream)

func newNoneStream(key, iv []byte, doe DecOrEnc) (cipher.Stream, error) {
	return noneStreamSingleton, nil
}

func ctrFromBlock(block cipher.Block, iv []byte, _ DecOrEnc) cipher.Stream {
	return cipher.NewCTR(block, iv)
}

func ofbFromBlock(block cipher.Block, iv []byte, _ DecOrEnc) cipher.Stream {
	return cipher.NewOFB(block, iv)
}

func cfbFromBlock(block cipher.Block, iv []byte, doe DecOrEnc) cipher.Stream {
	if doe == Encrypt {
		return cipher.NewCFBEncrypter(block, iv)
	}
	return cipher.NewCFBDecrypter(block, iv)
}

func newRC2Block(key []byte) (cipher.Block, error) {
	return rc2.New(key, 16)
}

type cipherInfo struct {
	keyLen       int
	ivLen        int
	newStream    func(key, iv []byte, doe DecOrEnc) (cipher.Stream, error)
	newBlock     func(key []byte) (cipher.Block, error)
	newFromBlock func(block cipher.Block, iv []byte, doe DecOrEnc) cipher.Stream
}

var streamCipherMethod = map[string]*cipherInfo{
	"aes-128-cfb":      {16, 16, newAESCFBStream, aes.NewCipher, cfbFromBlock},
	"aes-192-cfb":      {24, 16, newAESCFBStream, aes.NewCipher, cfbFromBlock},
	"aes-256-cfb":      {32, 16, newAESCFBStream, aes.NewCipher, cfbFromBlock},
	"aes-128-ctr":      {16, 16, newAESCTRStream, aes.NewCipher, ctrFromBlock},
	"aes-192-ctr":      {24, 16, newAESCTRStream, aes.NewCipher, ctrFromBlock},
	"aes-256-ctr":      {32, 16, newAESCTRStream, aes.NewCipher, ctrFromBlock},
	"aes-128-ofb":      {16, 16, newAESOFBStream, aes.NewCipher, ofbFromBlock},
	"aes-192-ofb":      {24, 16, newAESOFBStream, aes.NewCipher, ofbFromBlock},
	"aes-256-ofb":      {32, 16, newAESOFBStream, aes.NewCipher, ofbFromBlock},
	"des-cfb":          {8, 8, newDESStream, des.NewCipher, cfbFromBlock},
	"bf-cfb":           {16, 8, newBlowFishStream, func(key []byte) (cipher.Block, error) { return blowfish.NewCipher(key) }, cfbFromBlock},
	"cast5-cfb":        {16, 8, newCast5Stream, func(key []byte) (cipher.Block, error) { return cast5.NewCipher(key) }, cfbFromBlock},
	"rc4-md5":          {16, 16, newRC4MD5Stream, nil, nil},
	"rc4-md5-6":        {16, 6, newRC4MD5Stream, nil, nil},
	"chacha20":         {32, 8, newChaCha20Stream, nil, nil},
	"chacha20-ietf":    {32, 12, newChacha20IETFStream, nil, nil},
	"salsa20":          {32, 8, newSalsa20Stream, nil, nil},
	"camellia-128-cfb": {16, 16, newCamelliaStream, camellia.New, cfbFromBlock},
	"camellia-192-cfb": {24, 16, newCamelliaStream, camellia.New, cfbFromBlock},
	"camellia-256-cfb": {32, 16, newCamelliaStream, camellia.New, cfbFromBlock},
	"idea-cfb":         {16, 8, newIdeaStream, idea.NewCipher, cfbFromBlock},
	"rc2-cfb":          {16, 8, newRC2Stream, newRC2Block, cfbFromBlock},
	"seed-cfb":         {16, 8, newSeedStream, newRC2Block, cfbFromBlock},
	"rc4":              {16, 0, newRC4Stream, nil, nil},
	"none":             {16, 0, newNoneStream, nil, nil},
	"plain":            {16, 0, newNoneStream, nil, nil},
}

type StreamCipher struct {
	enc   cipher.Stream
	dec   cipher.Stream
	block cipher.Block
	key   []byte
	info  *cipherInfo
	ivMu  sync.Mutex
	encIV []byte
	decIV []byte
}

func (c *StreamCipher) newStream(iv []byte, doe DecOrEnc) (cipher.Stream, error) {
	if c.block != nil && c.info.newFromBlock != nil {
		return c.info.newFromBlock(c.block, iv, doe), nil
	}
	return c.info.newStream(c.key, iv, doe)
}

// NewStreamCipher creates a cipher that can be used in Dial() etc.
// Use cipher.Clone() to create a new cipher with the same method and password
// to avoid the cost of repeated cipher initialization.
func NewStreamCipher(method, password string) (c *StreamCipher, err error) {
	if password == "" {
		return nil, errEmptyPassword
	}
	if method == "" {
		method = "rc4-md5"
	}
	mi, ok := streamCipherMethod[method]
	if !ok {
		return nil, errors.New("Unsupported encryption method: " + method)
	}

	key := common.EVPBytesToKey(password, mi.keyLen)
	var block cipher.Block
	if mi.newBlock != nil {
		block, err = mi.newBlock(key)
		if err != nil {
			return nil, err
		}
	}

	c = &StreamCipher{key: key, block: block, info: mi}

	return c, nil
}

func (c *StreamCipher) EncryptInited() bool {
	return c.enc != nil
}

func (c *StreamCipher) DecryptInited() bool {
	return c.dec != nil
}

// InitEncrypt initializes the block cipher with CFB mode, returns IV.
func (c *StreamCipher) InitEncrypt() (iv []byte, err error) {
	if c.EncryptInited() {
		return c.EncIV(), nil
	}
	c.ivMu.Lock()
	iv = c.encIV
	c.ivMu.Unlock()
	if iv == nil {
		iv = make([]byte, c.info.ivLen)
		rand.Read(iv)
	}
	if c.enc, err = c.newStream(iv, Encrypt); err != nil {
		return nil, err
	}
	c.ivMu.Lock()
	c.encIV = iv
	c.ivMu.Unlock()
	return iv, nil
}

func (c *StreamCipher) NewEncryptor(iv []byte) (enc cipher.Stream, err error) {
	if iv == nil {
		iv = pool.GetBuffer(c.info.ivLen)
		defer pool.PutBuffer(iv)
	}
	iv = iv[:c.info.ivLen]
	rand.Read(iv)
	return c.newStream(iv, Encrypt)
}

func (c *StreamCipher) InitDecrypt(iv []byte) (err error) {
	c.dec, err = c.newStream(iv, Decrypt)
	return err
}

func (c *StreamCipher) NewDecryptor(iv []byte) (dec cipher.Stream, err error) {
	return c.newStream(iv, Decrypt)
}

func (c *StreamCipher) Encrypt(dst, src []byte) {
	c.enc.XORKeyStream(dst, src)
}

func (c *StreamCipher) Decrypt(dst, src []byte) {
	c.dec.XORKeyStream(dst, src)
}

// Clone creates a new cipher at its initial state.
func (c *StreamCipher) Clone() *StreamCipher {
	// This optimization maybe not necessary. But without this function, we
	// need to maintain a table cache for newTableCipher and use lock to
	// protect concurrent access to that cache.

	// AES and DES ciphers does not return specific types, so it's difficult
	// to create copy. But their initialization time is less than 4000ns on my
	// 2.26 GHz Intel Core 2 Duo processor. So no need to worry.

	// Currently, blow-fish and cast5 initialization cost is an order of
	// magnitude slower than other ciphers. (I'm not sure whether this is
	// because the current implementation is not highly optimized, or this is
	// the nature of the algorithm.)

	// Construct a fresh StreamCipher without copying ivMu or any per-stream
	// encryption/decryption state or IVs: keeping an IV would make InitEncrypt
	// reuse the parent's IV, encrypting two streams under the same key/IV pair
	// (fatal for CTR, OFB and CFB).
	return &StreamCipher{
		key:   c.key,
		block: c.block,
		info:  c.info,
	}
}

func (c *StreamCipher) Key() []byte {
	return c.key
}

func (c *StreamCipher) IV() []byte {
	c.ivMu.Lock()
	iv := c.encIV
	if iv == nil {
		iv = c.decIV
	}
	c.ivMu.Unlock()
	return iv
}

func (c *StreamCipher) EncIV() []byte {
	c.ivMu.Lock()
	iv := c.encIV
	c.ivMu.Unlock()
	return iv
}

func (c *StreamCipher) SetDecIV(iv []byte) {
	c.ivMu.Lock()
	c.decIV = iv
	c.ivMu.Unlock()
}

func (c *StreamCipher) InfoIVLen() int {
	return c.info.ivLen
}
