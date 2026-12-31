// https://github.com/shadowsocksr-backup/shadowsocks-rss/blob/master/doc/auth_chain_a.md

package proto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/common"
	rand "github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/transport/shadowsocksr/internal/crypto"
)

func init() {
	register("auth_chain_a", NewAuthChainA)
}

type authChainA struct {
	*ServerInfo
	randomClient crypto.Shift128plusContext
	randomServer crypto.Shift128plusContext
	recvInfo
	encodeBuf         bytes.Buffer
	packScratch       []byte
	decScratch        []byte
	encKeyBuf         [64]byte
	decKeyBuf         [64]byte
	tcpMss            atomic.Int32
	cipher            *ciphers.StreamCipher
	hasSentHeader     bool
	lastClientHash    []byte
	lastServerHash    []byte
	lastClientHashBuf [20]byte
	lastServerHashBuf [20]byte
	userKey           []byte
	userKeyLen        int
	base64UserKey     string
	uid               [4]byte
	salt              string
	data              *AuthData
	isChainB          bool
	dataSizeList      []int
	dataSizeList2     []int
	chunkID           uint32
}

func NewAuthChainA() IProtocol {
	a := &authChainA{
		salt: "auth_chain_a",
		recvInfo: recvInfo{
			recvID: 1,
		},
	}
	return a
}

func (a *authChainA) initUser() {
	params := strings.Split(a.ServerInfo.Param, ":")
	if len(params) >= 2 {
		if userID, err := strconv.Atoi(params[0]); err == nil {
			binary.LittleEndian.PutUint32(a.uid[:], uint32(userID))
			a.userKeyLen = len(params[1])
			a.userKey = []byte(params[1])
		}
	}
	if a.userKey == nil {
		rand.Read(a.uid[:])

		a.userKeyLen = len(a.Key)
		a.userKey = make([]byte, len(a.Key))
		copy(a.userKey, a.Key)
	}
	a.base64UserKey = base64.StdEncoding.EncodeToString(a.userKey)
}

func (a *authChainA) InitWithServerInfo(s *ServerInfo) {
	a.ServerInfo = s
	if s.TcpMss > 0 {
		a.tcpMss.Store(int32(s.TcpMss))
	} else {
		a.tcpMss.Store(1460)
	}
	if a.isChainB {
		a.authChainBInitDataSize()
	}
	a.initUser()
}

func (a *authChainA) SetData(data interface{}) {
	if auth, ok := data.(*AuthData); ok {
		a.data = auth
	}
}

func (a *authChainA) GetData() interface{} {
	if a.data == nil {
		a.data = &AuthData{}
	}
	return a.data
}

func authChainAGetRandLen(dataLength int, random *crypto.Shift128plusContext, lastHash []byte, dataSizeList, dataSizeList2 []int, overhead int) int {
	if dataLength > 1440 {
		return 0
	}
	random.InitFromBinDatalen(lastHash[:16], dataLength)
	if dataLength > 1300 {
		return int(random.Next() % 31)
	}
	if dataLength > 900 {
		return int(random.Next() % 127)
	}
	if dataLength > 400 {
		return int(random.Next() % 521)
	}
	return int(random.Next() % 1021)
}

func getRandStartPos(random *crypto.Shift128plusContext, randLength int) int {
	if randLength > 0 {
		return int(random.Next() % 8589934609 % uint64(randLength))
	}
	return 0
}

func (a *authChainA) getRandLen(dataLength int, random *crypto.Shift128plusContext, lastHash []byte, overhead int) int {
	if a.isChainB {
		return authChainBGetRandLen(dataLength, random, lastHash, a.dataSizeList, a.dataSizeList2, overhead)
	}
	return authChainAGetRandLen(dataLength, random, lastHash, a.dataSizeList, a.dataSizeList2, overhead)
}

func (a *authChainA) getClientRandLen(dataLength int, overhead int) int {
	return a.getRandLen(dataLength, &a.randomClient, a.lastClientHash, overhead)
}

func (a *authChainA) getServerRandLen(dataLength int, overhead int) int {
	return a.getRandLen(dataLength, &a.randomServer, a.lastServerHash, overhead)
}

func (a *authChainA) packedDataLen(data []byte) (chunkLength, randLength int) {
	dataLength := len(data)
	randLength = a.getClientRandLen(dataLength, a.Overhead)
	chunkLength = randLength + dataLength + 2 + 2
	return
}

func (a *authChainA) packData(outData []byte, data []byte, randLength int) {
	dataLength := len(data)
	outLength := randLength + dataLength + 2
	outData[0] = byte(dataLength) ^ a.lastClientHash[14]
	outData[1] = byte(dataLength>>8) ^ a.lastClientHash[15]

	{
		if dataLength > 0 {
			randPart1Length := getRandStartPos(&a.randomClient, randLength)
			rand.Read(outData[2 : 2+randPart1Length])
			a.cipher.Encrypt(outData[2+randPart1Length:], data)
			rand.Read(outData[2+randPart1Length+dataLength : outLength])
		} else {
			rand.Read(outData[2 : 2+randLength])
		}
	}

	keyLen := a.userKeyLen + 4
	var key []byte
	if keyLen <= len(a.encKeyBuf) {
		key = a.encKeyBuf[:keyLen]
	} else {
		key = make([]byte, keyLen)
	}
	copy(key, a.userKey)
	a.chunkID++
	binary.LittleEndian.PutUint32(key[a.userKeyLen:], a.chunkID)
	a.lastClientHash = common.HmacMD5Into(a.lastClientHashBuf[:0], key, outData[:outLength])
	copy(outData[outLength:], a.lastClientHash[:2])
}

const authheadLength = 4 + 8 + 4 + 16 + 4

func (a *authChainA) packAuthData(data []byte) (outData []byte) {
	outData = make([]byte, authheadLength, authheadLength+1500)
	a.data.connectionID++
	if a.data.connectionID > 0xFF000000 || a.data.clientID == nil {
		a.data.clientID = make([]byte, 4)
		rand.Read(a.data.clientID)
		b := make([]byte, 4)
		rand.Read(b)
		a.data.connectionID = binary.LittleEndian.Uint32(b) & 0xFFFFFF
	}
	var key = make([]byte, len(a.IV)+len(a.Key))
	copy(key, a.IV)
	copy(key[len(a.IV):], a.Key)

	encrypt := make([]byte, 20)
	t := time.Now().Unix()
	binary.LittleEndian.PutUint32(encrypt[:4], uint32(t))
	copy(encrypt[4:8], a.data.clientID)
	binary.LittleEndian.PutUint32(encrypt[8:], a.data.connectionID)
	binary.LittleEndian.PutUint16(encrypt[12:], uint16(a.Overhead))
	binary.LittleEndian.PutUint16(encrypt[14:16], 0)

	// first 12 bytes
	{
		rand.Read(outData[:4])
		a.lastClientHash = common.HmacMD5Into(a.lastClientHashBuf[:0], key, outData[:4])
		copy(outData[4:], a.lastClientHash[:8])
	}
	// uid & 16 bytes auth data
	{
		uid := make([]byte, 4)
		for i := 0; i < 4; i++ {
			uid[i] = a.uid[i] ^ a.lastClientHash[8+i]
		}
		aesCipherKey := common.EVPBytesToKey(a.base64UserKey+a.salt, 16)
		block, err := aes.NewCipher(aesCipherKey)
		if err != nil {
			return
		}
		encryptData := make([]byte, 16)
		iv := make([]byte, aes.BlockSize)
		cbc := cipher.NewCBCEncrypter(block, iv)
		cbc.CryptBlocks(encryptData, encrypt[:16])
		copy(encrypt[:4], uid[:])
		copy(encrypt[4:4+16], encryptData)
	}
	// final HMAC
	{
		a.lastServerHash = common.HmacMD5Into(a.lastServerHashBuf[:0], a.userKey, encrypt[0:20])

		copy(outData[12:], encrypt)
		copy(outData[12+20:], a.lastServerHash[:4])
	}

	// init cipher
	password := make([]byte, len(a.base64UserKey)+base64.StdEncoding.EncodedLen(16))
	copy(password, a.base64UserKey)
	base64.StdEncoding.Encode(password[len(a.base64UserKey):], a.lastClientHash[:16])
	a.cipher, _ = ciphers.NewStreamCipher("rc4", string(password))
	_, _ = a.cipher.InitEncrypt()
	_ = a.cipher.InitDecrypt(nil)

	// data
	chunkLength, randLength := a.packedDataLen(data)
	if authheadLength+chunkLength <= cap(outData) {
		outData = outData[:authheadLength+chunkLength]
	} else {
		newOutData := make([]byte, authheadLength+chunkLength)
		copy(newOutData, outData[:authheadLength])
		outData = newOutData
	}
	a.packData(outData[authheadLength:], data, randLength)
	return outData
}

func authChainAPktGetRandLen(ctx *crypto.Shift128plusContext, lastHash []byte) int {
	ctx.InitFromBin(lastHash)
	return int(ctx.Next() % 127)
}

// rc4XORStack derives a 16-byte EVP key from base64UserKey+base64(md5Data) on
// the stack and applies RC4 in place using a stack [256]uint8 S-box, avoiding
// the per-packet heap allocations from EVPBytesToKey, EncodeToString, and rc4.NewCipher.
func (a *authChainA) rc4XORStack(dst []byte, md5Data []byte) {
	encLen := base64.StdEncoding.EncodedLen(len(md5Data))
	var pwdStack [128]byte
	var pwd []byte
	if len(a.base64UserKey)+encLen <= len(pwdStack) {
		n := copy(pwdStack[:], a.base64UserKey)
		base64.StdEncoding.Encode(pwdStack[n:], md5Data)
		pwd = pwdStack[:n+encLen]
	} else {
		pwd = make([]byte, len(a.base64UserKey)+encLen)
		n := copy(pwd, a.base64UserKey)
		base64.StdEncoding.Encode(pwd[n:], md5Data)
	}
	key := md5.Sum(pwd)
	var s [256]uint8
	for i := range s {
		s[i] = uint8(i)
	}
	var j uint8
	for i := 0; i < 256; i++ {
		j += s[i] + key[i&15]
		s[i], s[j] = s[j], s[i]
	}
	var x, y uint8
	for i, b := range dst {
		x++
		y += s[x]
		s[x], s[y] = s[y], s[x]
		dst[i] = b ^ s[s[x]+s[y]]
	}
}

func (a *authChainA) EncodePkt(dst []byte) ([]byte, error) {
	origLen := len(dst)
	if cap(dst)-origLen < 3 {
		dst = append(dst, 0, 0, 0)
	}
	// Generate 3 random authData bytes in dst's tail headroom so passing them
	// to HmacMD5Into never forces stack authData to escape to the heap.
	authSlice := dst[origLen : origLen+3]
	rand.Read(authSlice)
	var authData [3]byte
	copy(authData[:], authSlice)

	var md5Buf [20]byte
	md5Data := common.HmacMD5Into(md5Buf[:0], a.Key, authSlice)

	var rng crypto.Shift128plusContext
	randDataLength := authChainAPktGetRandLen(&rng, md5Data)

	a.rc4XORStack(dst[:origLen], md5Data)

	totalLen := origLen + randDataLength + 3 + 4 + 1
	if cap(dst) >= totalLen {
		dst = dst[:totalLen]
	} else {
		grown := make([]byte, totalLen)
		copy(grown, dst[:origLen])
		dst = grown
	}
	rand.Read(dst[origLen : origLen+randDataLength])
	off := origLen + randDataLength
	copy(dst[off:off+3], authData[:])
	off += 3
	binary.LittleEndian.PutUint32(dst[off:off+4], binary.LittleEndian.Uint32(a.uid[:])^binary.LittleEndian.Uint32(md5Data[:4]))
	off += 4
	var tagBuf [20]byte
	dst[off] = common.HmacMD5Into(tagBuf[:0], a.userKey, dst[:off])[0]
	return dst, nil
}

func (a *authChainA) DecodePkt(in []byte) (out []byte, err error) {
	if len(in) < 9 {
		return nil, ErrAuthChainDataLengthError
	}
	var hmacBuf [20]byte
	if !bytes.Equal(common.HmacMD5Into(hmacBuf[:0], a.userKey, in[:len(in)-1])[:1], in[len(in)-1:]) {
		return nil, ErrAuthChainIncorrectHMAC
	}
	md5Data := common.HmacMD5Into(hmacBuf[:0], a.Key, in[len(in)-8:len(in)-1])

	var rng crypto.Shift128plusContext
	randDataLength := authChainAPktGetRandLen(&rng, md5Data)

	if len(in) < 8+randDataLength {
		return nil, ErrAuthChainDataLengthError
	}
	data := in[:len(in)-8-randDataLength]
	a.rc4XORStack(data, md5Data)
	return data, nil
}

func (a *authChainA) Encode(plainData []byte) (outData []byte, err error) {
	a.encodeBuf.Reset()
	dataLength := len(plainData)
	offset := 0
	if dataLength > 0 && !a.hasSentHeader {
		headSize := 1200
		if headSize > dataLength {
			headSize = dataLength
		}
		a.encodeBuf.Write(a.packAuthData(plainData[:headSize]))
		offset += headSize
		dataLength -= headSize
		a.hasSentHeader = true
	}
	mss := int(a.tcpMss.Load())
	if mss <= a.Overhead {
		mss = 1460
	}
	unitSize := mss - a.Overhead
	if unitSize < 1 {
		unitSize = 1
	}
	for dataLength > unitSize {
		dataLen, randLength := a.packedDataLen(plainData[offset : offset+unitSize])
		if cap(a.packScratch) < dataLen {
			a.packScratch = make([]byte, dataLen)
		}
		b := a.packScratch[:dataLen]
		a.packData(b, plainData[offset:offset+unitSize], randLength)
		a.encodeBuf.Write(b)
		dataLength -= unitSize
		offset += unitSize
	}
	if dataLength > 0 {
		dataLen, randLength := a.packedDataLen(plainData[offset:])
		if cap(a.packScratch) < dataLen {
			a.packScratch = make([]byte, dataLen)
		}
		b := a.packScratch[:dataLen]
		a.packData(b, plainData[offset:], randLength)
		a.encodeBuf.Write(b)
	}
	return a.encodeBuf.Bytes(), nil
}

func (a *authChainA) Decode(plainData []byte) (outData []byte, n int, err error) {
	a.buffer.Reset()
	if a.cipher == nil || len(a.lastServerHash) < 16 {
		return nil, 0, ErrAuthChainDataLengthError
	}
	keyLen := len(a.userKey) + 4
	var key []byte
	if keyLen <= len(a.decKeyBuf) {
		key = a.decKeyBuf[:keyLen]
	} else {
		key = make([]byte, keyLen)
	}
	readlenth := 0
	copy(key, a.userKey)
	var hashBuf [20]byte
	for len(plainData) > 4 {
		binary.LittleEndian.PutUint32(key[len(a.userKey):], a.recvID)
		dataLen := (int)((uint(plainData[1]^a.lastServerHash[15]) << 8) + uint(plainData[0]^a.lastServerHash[14]))
		randLen := a.getServerRandLen(dataLen, a.Overhead)
		length := randLen + dataLen
		if length >= 4096 {
			return nil, 0, ErrAuthChainDataLengthError
		}
		length += 4
		if length > len(plainData) {
			break
		}

		hash := common.HmacMD5Into(hashBuf[:0], key, plainData[:length-2])
		if !bytes.Equal(hash[:2], plainData[length-2:length]) {
			return nil, 0, ErrAuthChainIncorrectHMAC
		}
		var dataPos int
		if dataLen > 0 && randLen > 0 {
			dataPos = 2 + getRandStartPos(&a.randomServer, randLen)
		} else {
			dataPos = 2
		}
		if dataPos+dataLen > length-2 {
			return nil, 0, ErrAuthChainDataLengthError
		}
		if cap(a.decScratch) < dataLen {
			a.decScratch = make([]byte, dataLen)
		}
		b := a.decScratch[:dataLen]
		a.cipher.Decrypt(b, plainData[dataPos:dataPos+dataLen])
		a.buffer.Write(b)
		if a.recvID == 1 {
			if a.buffer.Len() < 2 {
				return nil, 0, ErrAuthChainDataLengthError
			}
			mss := int(binary.LittleEndian.Uint16(a.buffer.Next(2)))
			if mss < 500 {
				mss = 500
			}
			a.tcpMss.Store(int32(mss))
		}
		copy(a.lastServerHashBuf[:], hash)
		a.lastServerHash = a.lastServerHashBuf[:len(hash)]
		a.recvID++
		plainData = plainData[length:]
		readlenth += length

	}
	return a.buffer.Bytes(), readlenth, nil
}

func (a *authChainA) GetOverhead() int {
	return 4
}
