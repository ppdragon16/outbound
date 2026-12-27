package vmess

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"hash/crc32"
	"hash/fnv"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/pool"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	KDFSaltConstAuthIDEncryptionKey             = "AES Auth ID Encryption"
	KDFSaltConstAEADRespHeaderLenKey            = "AEAD Resp Header Len Key"
	KDFSaltConstAEADRespHeaderLenIV             = "AEAD Resp Header Len IV"
	KDFSaltConstAEADRespHeaderPayloadKey        = "AEAD Resp Header Key"
	KDFSaltConstAEADRespHeaderPayloadIV         = "AEAD Resp Header IV"
	KDFSaltConstVMessAEADKDF                    = "VMess AEAD KDF"
	KDFSaltConstVMessHeaderPayloadAEADKey       = "VMess Header AEAD Key"
	KDFSaltConstVMessHeaderPayloadAEADIV        = "VMess Header AEAD Nonce"
	KDFSaltConstVMessHeaderPayloadLengthAEADKey = "VMess Header AEAD Key_Length"
	KDFSaltConstVMessHeaderPayloadLengthAEADIV  = "VMess Header AEAD Nonce_Length"
)

// ChunkSizeEncoder is a utility class to encode size value into bytes.
type ChunkSizeEncoder interface {
	SizeBytes() int32
	Encode(uint16, []byte) []byte
}

// ChunkSizeDecoder is a utility class to decode size value from bytes.
type ChunkSizeDecoder interface {
	SizeBytes() int32
	Decode([]byte) (uint16, error)
}

type Cipher string

const (
	CipherC20P1305  Cipher = "chacha20-poly1305"
	CipherAES128GCM Cipher = "aes-128-gcm"
)

const (
	OptionChunkStream        = 1
	OptionChunkLengthMasking = 4
	OptionGlobalPadding      = 8
)

func ContainOption(options byte, option byte) bool {
	return options&option == option
}

func ParseCipherFromSecurity(security byte) (Cipher, error) {
	switch security {
	case 4:
		return CipherC20P1305, nil
	case 3:
		return CipherAES128GCM, nil
	default:
		return "", fmt.Errorf("unexpected security: %v", security)
	}
}

func (c Cipher) ToSecurity() byte {
	switch c {
	case CipherC20P1305:
		return 4
	case CipherAES128GCM:
		return 3
	default:
		//log.Warn("unexpected cipher: %v", c)
		return CipherAES128GCM.ToSecurity()
	}
}

var (
	NewCipherMapper = map[Cipher]func(key []byte) (cipher.AEAD, error){
		CipherC20P1305:  NewC20P1305,
		CipherAES128GCM: NewAesGcm,
	}
)

type hMacCreator struct {
	parent *hMacCreator
	value  []byte
}

func (h *hMacCreator) Create() hash.Hash {
	if h.parent == nil {
		return hmac.New(sha256.New, h.value)
	}
	return hmac.New(h.parent.Create, h.value)
}

var kdfSHA256Pool = sync.Pool{
	New: func() any { return sha256.New() },
}

func evalKDF(h hash.Hash, layers [][]byte, out *[32]byte, p1, p2 []byte) {
	if len(layers) == 0 {
		h.Reset()
		if len(p1) > 0 {
			_, _ = h.Write(p1)
		}
		if len(p2) > 0 {
			_, _ = h.Write(p2)
		}
		h.Sum(out[:0])
		return
	}
	salt := layers[len(layers)-1]
	rest := layers[:len(layers)-1]
	var k [64]byte
	if len(salt) > 64 {
		var tmp [32]byte
		evalKDF(h, rest, &tmp, salt, nil)
		copy(k[:], tmp[:])
	} else {
		copy(k[:], salt)
	}
	var ipad, opad [64]byte
	for i := range 64 {
		ipad[i] = k[i] ^ 0x36
		opad[i] = k[i] ^ 0x5c
	}
	var inner [32]byte
	if len(rest) == 0 {
		h.Reset()
		_, _ = h.Write(ipad[:])
		if len(p1) > 0 {
			_, _ = h.Write(p1)
		}
		if len(p2) > 0 {
			_, _ = h.Write(p2)
		}
		h.Sum(inner[:0])
		h.Reset()
		_, _ = h.Write(opad[:])
		_, _ = h.Write(inner[:])
		h.Sum(out[:0])
		return
	}
	// General nested HMAC: outer's Write(ipad) + Write(p1) + Write(p2) feeds rest.
	var msgBuf [256]byte
	msg := msgBuf[:0]
	msg = append(msg, ipad[:]...)
	msg = append(msg, p1...)
	msg = append(msg, p2...)
	evalKDF(h, rest, &inner, msg, nil)
	evalKDF(h, rest, out, opad[:], inner[:])
}

func kdfInto(out *[32]byte, key []byte, path ...[]byte) {
	var layersBuf [8][]byte
	var layers [][]byte
	if 1+len(path) <= len(layersBuf) {
		layers = layersBuf[:1+len(path)]
	} else {
		layers = make([][]byte, 1+len(path))
	}
	layers[0] = []byte(KDFSaltConstVMessAEADKDF)
	copy(layers[1:], path)
	h := kdfSHA256Pool.Get().(hash.Hash)
	evalKDF(h, layers, out, key, nil)
	kdfSHA256Pool.Put(h)
}

func KDF(key []byte, path ...[]byte) []byte {
	hmacCreator := &hMacCreator{value: []byte(KDFSaltConstVMessAEADKDF)}
	for _, v := range path {
		hmacCreator = &hMacCreator{value: []byte(v), parent: hmacCreator}
	}
	hmacf := hmacCreator.Create()
	hmacf.Write(key)
	return hmacf.Sum(nil)
}

func PutEAuthID(dst []byte, cmdKey []byte) []byte {
	return PutEAuthIDWithBlock(dst, cmdKey, nil)
}

func PutEAuthIDWithBlock(dst []byte, cmdKey []byte, authIDBlock cipher.Block) []byte {
	binary.BigEndian.PutUint64(dst[:8], uint64(time.Now().Unix()))
	fastrand.Read(dst[8:12])
	binary.BigEndian.PutUint32(dst[12:], crc32.ChecksumIEEE(dst[:12]))
	if authIDBlock == nil {
		var key [32]byte
		kdfInto(&key, cmdKey, []byte(KDFSaltConstAuthIDEncryptionKey))
		authIDBlock, _ = aes.NewCipher(key[:16])
	}
	authIDBlock.Encrypt(dst[:16], dst[:16])
	return dst[:16]
}

func ReqInstructionDataFromPool(metadata Metadata) []byte {
	P := fastrand.Intn(1 << 4)
	// 1 + 16 + 16 + 1 + 1 + 1 + 1 + 1 + 2 + 1 + metadata.AddrLen() + P + 4
	buf := pool.GetBuffer(metadata.AddrLen() + P + 45)
	buf[0] = 1               // version
	fastrand.Read(buf[1:34]) // random IV(16), Key(16), V(1)
	// https://github.com/v2fly/v2ray-core/blob/a66bb28aee661caa191b5746ba4915eb99e12c59/proxy/vmess/outbound/outbound.go#L112
	//buf[34] = OptionChunkStream | OptionChunkLengthMasking | OptionGlobalPadding
	buf[34] = OptionChunkStream | OptionChunkLengthMasking | OptionGlobalPadding
	// https://github.com/v2fly/v2ray-core/blob/054e6679830885c94cc37d27ab2aa96b5b37e019/common/protocol/headers.pb.go#L37
	buf[35] = byte(P)<<4 | Cipher(metadata.Cipher).ToSecurity()
	buf[36] = 0                                           // Reserved
	buf[37] = NetworkToByte(metadata.Network)             // TCP/UDP
	binary.BigEndian.PutUint16(buf[38:40], metadata.Port) // Port
	buf[40] = MetadataTypeToByte(metadata.Type)           // Address Type
	addrLen := metadata.PutAddr(buf[41:])                 // Address
	n := len(buf) - 4
	if P > 0 {
		fastrand.Read(buf[41+addrLen : n])
	}
	h := fnv.New32a()
	h.Write(buf[:n])
	binary.BigEndian.PutUint32(buf[n:], h.Sum32()) // FNV1a
	return buf
}

func EncryptReqHeaderFromPool(instruction []byte, cmdKey []byte) ([]byte, error) {
	return encryptReqHeaderFromPoolWithBlock(instruction, cmdKey, nil)
}

func encryptReqHeaderFromPoolWithBlock(instruction []byte, cmdKey []byte, authIDBlock cipher.Block) ([]byte, error) {
	buf := pool.GetBuffer(58 + len(instruction)) // EAuthID(16) + length(2) + tag(16) + nonce(8) + len(instruction) + tag(16)
	eAuthID := PutEAuthIDWithBlock(buf, cmdKey, authIDBlock)
	connectionNonce := buf[34:42] // 16+2+16
	fastrand.Read(connectionNonce)

	var derived [32]byte
	kdfInto(&derived, cmdKey, []byte(KDFSaltConstVMessHeaderPayloadLengthAEADKey), eAuthID, connectionNonce)
	gcm, err := NewAesGcm(derived[:16])
	if err != nil {
		pool.PutBuffer(buf)
		return nil, err
	}
	binary.BigEndian.PutUint16(buf[16:18], uint16(len(instruction)))
	kdfInto(&derived, cmdKey, []byte(KDFSaltConstVMessHeaderPayloadLengthAEADIV), eAuthID, connectionNonce)
	gcm.Seal(buf[16:16], derived[:12], buf[16:18], eAuthID)

	kdfInto(&derived, cmdKey, []byte(KDFSaltConstVMessHeaderPayloadAEADKey), eAuthID, connectionNonce)
	gcm, err = NewAesGcm(derived[:16])
	if err != nil {
		pool.PutBuffer(buf)
		return nil, err
	}
	kdfInto(&derived, cmdKey, []byte(KDFSaltConstVMessHeaderPayloadAEADIV), eAuthID, connectionNonce)
	gcm.Seal(buf[42:42], derived[:12], instruction, eAuthID)

	return buf, nil
}

func RespHeaderFromPool(V byte) []byte {
	buf := pool.GetBuffer(4) // V(1)+Option(1)+Cmd(1)+InstructionLen(1)
	buf[0] = V
	buf[1] = 0
	buf[2] = 0
	buf[3] = 0
	// no instruction data
	return buf
}

func NewAesGcm(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// GenerateChacha20Poly1305Key generates a 32-byte key from a given 16-byte array.
func GenerateChacha20Poly1305KeyFromPool(b []byte) []byte {
	key := pool.GetBuffer(32)
	t := md5.Sum(b)
	copy(key, t[:])
	t = md5.Sum(key[:16])
	copy(key[16:], t[:])
	return key
}

func NewC20P1305(key []byte) (cipher.AEAD, error) {
	if len(key) == 16 {
		key = GenerateChacha20Poly1305KeyFromPool(key)
		defer pool.PutBuffer(key)
	}
	return chacha20poly1305.New(key)
}
