package shadowsocks_2022

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/pkg/oops"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/shadowsocks"
	"github.com/daeuniverse/outbound/protocol/socks5"
	"lukechampine.com/blake3"
)

func (c *TCPConn) Upstream() any { return c.Conn }

const (
	TCPChunkMaxLen = (1 << 16) - 1

	HeaderTypeClientStream = 0
	HeaderTypeServerStream = 1
)

// TCPConn represents a Shadowsocks TCP connection
type TCPConn struct {
	net.Conn
	addr           socks5.AddressInfo
	cipherConf     *ciphers.CipherConf2022
	pskList        [][]byte
	identityHashes [][16]byte
	uPSK           []byte

	cipherRead  cipher.AEAD
	cipherWrite cipher.AEAD
	onceRead    bool
	onceWrite   bool
	writeBroken bool

	// requestSalt is the salt this client sent with its request stream. The
	// response fixed-length header echoes it and SIP022 §3.1.3 requires the
	// client to check the echoed value against the request salt, which binds
	// a response stream to this request. Guarded by saltMu because the first
	// Read and first Write may run on different goroutines.
	requestSalt    [32]byte
	requestSaltLen uint8
	saltMu         sync.RWMutex

	nonceRead  [12]byte
	nonceWrite [12]byte

	readMutex  sync.Mutex
	writeMutex sync.Mutex
	closeOnce  sync.Once
	closeErr   error
	readClosed atomic.Bool

	reader         *iout.AdaptiveReader
	bufReader      shadowsocks.ReusableReader
	lenReadBuf     [32]byte
	respHdrBuf     [64]byte // max: Fixed(11) + Salt(32) + Tag(16) = 59 bytes
	chunkLengthBuf [2]byte
}

type tcpCloseWriteConn struct {
	TCPConn
	netproxy.CloseWriter
}

func newTCPConn(conn net.Conn, conf *ciphers.CipherConf2022, pskList [][]byte, uPSK []byte, addr socks5.AddressInfo, identityHashes [][16]byte) net.Conn {
	if cw, ok := conn.(netproxy.CloseWriter); ok {
		return &tcpCloseWriteConn{
			TCPConn: TCPConn{
				Conn:           conn,
				addr:           addr,
				cipherConf:     conf,
				pskList:        pskList,
				identityHashes: identityHashes,
				uPSK:           uPSK,
			},
			CloseWriter: cw,
		}
	}
	return &TCPConn{
		Conn:           conn,
		addr:           addr,
		cipherConf:     conf,
		pskList:        pskList,
		identityHashes: identityHashes,
		uPSK:           uPSK,
	}
}

func NewTCPConn(conn net.Conn, conf *ciphers.CipherConf2022, pskList [][]byte, uPSK []byte, addr *socks5.AddressInfo) net.Conn {
	var info socks5.AddressInfo
	if addr != nil {
		info = *addr
	}
	return newTCPConn(conn, conf, pskList, uPSK, info, nil)
}

func (c *TCPConn) releaseReadStateLocked() {
	c.bufReader.Reset()
	if c.reader != nil {
		c.reader.Release()
		c.reader = nil
	}
}

func (c *TCPConn) Close() error {
	c.closeOnce.Do(func() {
		// Mark closed and wake any blocked Read before attempting to recycle
		// bufReader/reader under readMutex. If a Read still holds readMutex, its
		// defer observes readClosed and cleans up safely under the lock.
		c.readClosed.Store(true)
		_ = c.Conn.SetReadDeadline(time.Now())
		c.closeErr = c.Conn.Close()
		if c.readMutex.TryLock() {
			c.releaseReadStateLocked()
			c.readMutex.Unlock()
		}
	})
	return c.closeErr
}

func (c *TCPConn) Read(b []byte) (n int, err error) {
	c.readMutex.Lock()
	defer func() {
		if c.readClosed.Load() {
			c.releaseReadStateLocked()
		}
		c.readMutex.Unlock()
		if c.readClosed.Load() {
			c.readMutex.Lock()
			c.releaseReadStateLocked()
			c.readMutex.Unlock()
		}
	}()
	if c.readClosed.Load() {
		return 0, net.ErrClosed
	}
	if len(b) == 0 {
		return 0, nil
	}

	if n = c.bufReader.Read(b); n > 0 {
		return n, nil
	}

	if c.reader == nil {
		c.reader = iout.NewAdaptiveReader(c.Conn)
	}

	var payloadLength int

	nonceRead := c.nonceRead[:]
	for {
		if !c.onceRead {
			salt := c.respHdrBuf[:c.cipherConf.SaltLen]
			n, err = io.ReadFull(c.reader, salt)
			if err != nil {
				return 0, err
			}
			c.cipherRead, err = CreateCipher(c.uPSK, salt, c.cipherConf)
			if err != nil {
				return 0, oops.Wrapf(err, "fail to initiate cipher")
			}

			// Fixed Header + Server Salt
			hLen := 11 + c.cipherConf.SaltLen + c.cipherConf.TagLen
			headerRaw := c.respHdrBuf[:hLen]
			if _, err := io.ReadFull(c.reader, headerRaw); err != nil {
				return 0, err
			}
			header, err := c.cipherRead.Open(headerRaw[:0], nonceRead, headerRaw, nil)
			if err != nil {
				return 0, protocol.ErrFailAuth
			}
			common.BytesIncLittleEndian(nonceRead)
			offset := 0
			typ := uint8(header[offset])
			offset += 1
			timestamp := binary.BigEndian.Uint64(header[offset : offset+8])
			offset += 8

			if typ != HeaderTypeServerStream {
				return 0, fmt.Errorf("received unexpected header type: %d", typ)
			}

			if !timestampInWindow(timestamp, time.Now()) {
				return 0, protocol.ErrReplayAttack
			}

			// SIP022 §3.1.3: the client MUST check the request salt echoed in
			// the response header against the salt it sent, which binds the
			// response stream to this request. The echo lives between the
			// timestamp and the payload length in the fixed header.
			c.saltMu.RLock()
			sent := c.requestSalt[:c.requestSaltLen]
			matched := len(sent) == c.cipherConf.SaltLen &&
				bytes.Equal(sent, header[offset:offset+c.cipherConf.SaltLen])
			c.saltMu.RUnlock()
			if !matched {
				return 0, protocol.ErrFailAuth
			}

			// Skip request salt
			offset += c.cipherConf.SaltLen

			payloadLength = int(binary.BigEndian.Uint16(header[offset : offset+2]))

			c.onceRead = true
		} else {
			lenBuf := c.lenReadBuf[:2+c.cipherConf.TagLen]
			if _, err := io.ReadFull(c.reader, lenBuf); err != nil {
				return 0, err
			}
			payloadLenBuf, err := c.cipherRead.Open(lenBuf[:0], nonceRead, lenBuf, nil)
			if err != nil {
				return 0, protocol.ErrFailAuth
			}
			common.BytesIncLittleEndian(nonceRead)
			payloadLength = int(binary.BigEndian.Uint16(payloadLenBuf))
		}

		if len(b) >= payloadLength+c.cipherConf.TagLen {
			// Fast path
			// Uses b for inplace decryption if it's bigger than Payload + Tag
			target := b[:payloadLength+c.cipherConf.TagLen]
			if _, err = io.ReadFull(c.reader, target); err != nil {
				return 0, err
			}
			if _, err = c.cipherRead.Open(b[:0], nonceRead, target, nil); err != nil {
				return 0, protocol.ErrFailAuth
			}
			common.BytesIncLittleEndian(nonceRead)
			if payloadLength == 0 {
				continue
			}
			return payloadLength, nil
		}

		// Slow path
		payload := pool.GetBuffer(payloadLength + c.cipherConf.TagLen)
		if _, err = io.ReadFull(c.reader, payload); err != nil {
			pool.PutBuffer(payload)
			return 0, err
		}
		decrypted, err := c.cipherRead.Open(payload[:0], nonceRead, payload, nil)
		if err != nil {
			// Keep the original slice: Open returns nil on auth failure, so
			// putting the result would leak the buffer.
			pool.PutBuffer(payload)
			return 0, protocol.ErrFailAuth
		}
		common.BytesIncLittleEndian(nonceRead)
		if payloadLength == 0 {
			pool.PutBuffer(payload)
			continue
		}

		n = copy(b, decrypted)
		if len(decrypted) > n {
			c.bufReader.Fill(decrypted, n)
		} else {
			pool.PutBuffer(payload)
		}
		return n, nil
	}
}

func EncodeRequestHeaderInPlace(typ uint8, ts uint64, addr *socks5.AddressInfo, b []byte, dstFixed []byte, dstVar []byte) (int, int, int, error) {
	// 1. 写入 Variable Header 的地址部分
	curr, err := socks5.WriteAddrInfoInplace(addr, dstVar)
	if err != nil {
		return 0, 0, 0, err
	}

	// 2. 写入 PaddingLen (2 bytes). Per SIP022 §3.1.2, an empty initial payload
	// must carry random padding in [1, 900] bytes so servers do not reject it.
	padLen := 0
	if len(b) == 0 {
		padLen = 1 + fastrand.Intn(900)
	}
	if len(dstVar) < curr+2+padLen {
		return 0, 0, 0, io.ErrShortBuffer
	}
	binary.BigEndian.PutUint16(dstVar[curr:], uint16(padLen))
	if padLen > 0 {
		_, _ = fastrand.Read(dstVar[curr+2 : curr+2+padLen])
	}

	vHeaderOff := curr + 2 + padLen

	// 3. 确定 Payload 填充限制 (协议 16KB vs 缓冲区剩余空间)
	vMaxConsumeOff := min(TCPChunkMaxLen, len(dstVar))

	// 4. 执行拷贝并获取实际消耗长度
	consumed := 0
	if vMaxConsumeOff > vHeaderOff {
		consumed = copy(dstVar[vHeaderOff:vMaxConsumeOff], b)
	}
	vTotal := vHeaderOff + consumed

	// 5. 填充 Fixed Header (dstFixed)
	// 布局：Type(1) + Timestamp(8) + VarHeaderLen(2)
	dstFixed[0] = typ
	binary.BigEndian.PutUint64(dstFixed[1:9], ts)
	binary.BigEndian.PutUint16(dstFixed[9:11], uint16(vTotal))

	return 11, vTotal, consumed, nil
}

func (c *TCPConn) Write(b []byte) (n int, err error) {
	n = len(b)
	c.writeMutex.Lock()
	defer c.writeMutex.Unlock()
	if c.writeBroken {
		return 0, net.ErrClosed
	}
	firstWrite := !c.onceWrite
	if !firstWrite && len(b) == 0 {
		return 0, nil
	}

	// 1. 预计算缓冲空间，上限 64 KiB 避免 64 KiB+ 写溢出到 72 KiB 或堆分配
	const maxWriteBuf = 64 << 10
	chunkOverhead := 2 + 2*c.cipherConf.TagLen
	var totalNeed int
	if firstWrite {
		totalNeed = c.cipherConf.SaltLen + (len(c.pskList)-1)*16 + 2048 + len(b) + (len(b)/TCPChunkMaxLen+2)*chunkOverhead
	} else {
		numChunks := (len(b) + TCPChunkMaxLen - 1) / TCPChunkMaxLen
		totalNeed = len(b) + numChunks*chunkOverhead
	}
	bufSize := totalNeed
	if bufSize > maxWriteBuf {
		bufSize = maxWriteBuf
	}
	buf := pool.GetBuffer(bufSize)
	defer pool.PutBuffer(buf)

	curr := 0
	remainingB := b
	written := 0
	batchPlain := 0

	nonceWrite := c.nonceWrite[:]
	if !c.onceWrite {
		// --- A. Salt ---
		salt := buf[curr : curr+c.cipherConf.SaltLen]
		fastrand.Read(salt)
		c.saltMu.Lock()
		c.requestSaltLen = uint8(copy(c.requestSalt[:], salt))
		c.saltMu.Unlock()
		curr += c.cipherConf.SaltLen

		// 初始化会话加密器
		c.cipherWrite, err = CreateCipher(c.uPSK, salt, c.cipherConf)
		if err != nil {
			return 0, err
		}

		// 预留 Header 的明文空间 (Fixed 11 + Var 最大约 1500)
		// 这个空间也可以用来做subKey buffer。
		headerBuf := pool.GetBuffer(2048)
		defer pool.PutBuffer(headerBuf)

		// --- B. Identity Headers ---
		subKeyBuf := headerBuf[:c.cipherConf.KeyLen]
		for i := 0; i < len(c.pskList)-1; i++ {
			bc, err := c.cipherConf.NewBlockCipher(GenerateSubKey(c.pskList[i], salt, Shadowsocks2022IdentityHeaderInfo, subKeyBuf))
			if err != nil {
				return 0, fmt.Errorf("failed to derive identity header cipher for PSK #%d: %w", i, err)
			}
			var plaintext [16]byte
			if i < len(c.identityHashes) {
				plaintext = c.identityHashes[i]
			} else {
				h := blake3.Sum512(c.pskList[i+1])
				copy(plaintext[:], h[:16])
			}
			bc.Encrypt(buf[curr:curr+16], plaintext[:])
			curr += 16
		}

		// --- C. Request Headers (Fixed + Variable) ---
		fHeader := headerBuf[:11]
		vHeader := headerBuf[11:]
		fLen, vLen, consumed, err := EncodeRequestHeaderInPlace(
			HeaderTypeClientStream, uint64(time.Now().Unix()),
			&c.addr, remainingB, fHeader, vHeader)
		if err != nil {
			return 0, err
		}
		remainingB = remainingB[consumed:]
		batchPlain += consumed

		// 1. Seal Fixed Header 到 buf
		c.cipherWrite.Seal(buf[curr:curr], nonceWrite, fHeader[:fLen], nil)
		curr += fLen + c.cipherConf.TagLen
		common.BytesIncLittleEndian(nonceWrite)

		// 2. Seal Variable Header 到 buf
		c.cipherWrite.Seal(buf[curr:curr], nonceWrite, vHeader[:vLen], nil)
		curr += vLen + c.cipherConf.TagLen
		common.BytesIncLittleEndian(nonceWrite)
	}

	// --- D. Data Chunks ---
	chunkLengthBuf := c.chunkLengthBuf[:]
	maxChunk := min(TCPChunkMaxLen, len(buf)-chunkOverhead)
	for len(remainingB) > 0 {
		chunkLen := min(maxChunk, len(remainingB))
		if curr > 0 && curr+chunkLen+chunkOverhead > len(buf) {
			if _, err = iout.WriteFull(c.Conn, buf[:curr]); err != nil {
				c.writeBroken = true
				return written, err
			}
			if firstWrite && !c.onceWrite {
				c.onceWrite = true
			}
			written += batchPlain
			batchPlain = 0
			curr = 0
		}

		// 1. Seal Length (2 bytes)
		binary.BigEndian.PutUint16(chunkLengthBuf, uint16(chunkLen))
		c.cipherWrite.Seal(buf[curr:curr], nonceWrite, chunkLengthBuf, nil)
		curr += 2 + c.cipherConf.TagLen
		common.BytesIncLittleEndian(nonceWrite)

		// 2. Seal Payload
		// 注意：Payload 数据在 remainingB 中，Seal 到 buf[curr:]
		c.cipherWrite.Seal(buf[curr:curr], nonceWrite, remainingB[:chunkLen], nil)
		curr += chunkLen + c.cipherConf.TagLen
		common.BytesIncLittleEndian(nonceWrite)

		batchPlain += chunkLen
		remainingB = remainingB[chunkLen:]
	}

	// --- E. 发送 ---
	// The salt, identity and request headers ride in the first flush, so the
	// handshake stays uncommitted until that flush completes.
	if curr > 0 {
		if _, err = iout.WriteFull(c.Conn, buf[:curr]); err != nil {
			c.writeBroken = true
			return written, err
		}
	}
	if firstWrite {
		c.onceWrite = true
	}
	return n, nil
}
