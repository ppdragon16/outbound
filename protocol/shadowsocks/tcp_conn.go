package shadowsocks

import (
	"crypto/cipher"
	"encoding/binary"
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
	"github.com/daeuniverse/outbound/protocol/socks5"
)

// TCPChunkMaxLen defines the maximum size of a single SS AEAD chunk payload (16KB - 1).
const TCPChunkMaxLen = (1 << 14) - 1

type TCPConn struct {
	net.Conn
	addr       socks5.AddressInfo
	cipherConf *ciphers.CipherConf
	masterKey  []byte

	cipherRead  cipher.AEAD
	cipherWrite cipher.AEAD
	onceRead    bool
	onceWrite   bool
	writeBroken bool
	nonceRead   [ciphers.MaxNonceSize]byte
	nonceWrite  [ciphers.MaxNonceSize]byte

	readMutex  sync.Mutex
	writeMutex sync.Mutex
	closeOnce  sync.Once
	closeErr   error
	readClosed atomic.Bool

	reader      *iout.AdaptiveReader
	bufReader   ReusableReader
	lenReadBuf  [32]byte
	lenWriteBuf [2]byte
}

func (c *TCPConn) Upstream() any { return c.Conn }

type tcpCloseWriteConn struct {
	TCPConn
	netproxy.CloseWriter
}

func newTCPConn(conn net.Conn, conf *ciphers.CipherConf, masterKey []byte, addr socks5.AddressInfo) net.Conn {
	if cw, ok := conn.(netproxy.CloseWriter); ok {
		return &tcpCloseWriteConn{
			TCPConn: TCPConn{
				Conn:       conn,
				addr:       addr,
				cipherConf: conf,
				masterKey:  masterKey,
			},
			CloseWriter: cw,
		}
	}
	return &TCPConn{
		Conn:       conn,
		addr:       addr,
		cipherConf: conf,
		masterKey:  masterKey,
	}
}

func NewTCPConn(conn net.Conn, conf *ciphers.CipherConf, masterKey []byte, addr *socks5.AddressInfo) net.Conn {
	var info socks5.AddressInfo
	if addr != nil {
		info = *addr
	}
	return newTCPConn(conn, conf, masterKey, info)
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

	// 1. Prioritize reading from buffered leftover data (zero-copy)
	if n = c.bufReader.Read(b); n > 0 {
		return n, nil
	}

	if c.reader == nil {
		c.reader = iout.NewAdaptiveReader(c.Conn)
	}

	// 2. Handshake: Receive and verify Salt
	if !c.onceRead {
		salt := c.lenReadBuf[:c.cipherConf.SaltLen]
		if _, err = io.ReadFull(c.reader, salt); err != nil {
			return 0, err
		}
		c.cipherRead, err = CreateCipher(c.masterKey, salt, c.cipherConf)
		if err != nil {
			return 0, oops.Wrapf(err, "failed to initiate cipher")
		}
		c.onceRead = true
	}

	// 3. Decrypt Chunk Length (2 bytes + Tag) and Payload Chunk.
	// Loop past valid 0-length authenticated chunks so Read never returns (0, nil).
	lenBufSize := 2 + c.cipherConf.TagLen
	lenBuf := c.lenReadBuf[:lenBufSize]
	nonceRead := c.nonceRead[:c.cipherConf.NonceLen]
	for {
		if _, err = io.ReadFull(c.reader, lenBuf[:lenBufSize]); err != nil {
			return 0, err
		}
		pLenPlain, err := c.cipherRead.Open(lenBuf[:0], nonceRead, lenBuf[:lenBufSize], nil)
		if err != nil {
			return 0, protocol.ErrFailAuth
		}
		common.BytesIncLittleEndian(nonceRead)
		payloadLength := int(binary.BigEndian.Uint16(pLenPlain))

		// 4. Decrypt Payload Chunk
		totalChunkLen := payloadLength + c.cipherConf.TagLen

		// Fast path: User buffer is large enough for [Payload + Tag]
		if len(b) >= totalChunkLen {
			if _, err = io.ReadFull(c.reader, b[:totalChunkLen]); err != nil {
				return 0, err
			}
			// In-place decryption directly into user buffer
			if _, err = c.cipherRead.Open(b[:0], nonceRead, b[:totalChunkLen], nil); err != nil {
				return 0, protocol.ErrFailAuth
			}
			common.BytesIncLittleEndian(nonceRead)
			if payloadLength == 0 {
				continue
			}
			return payloadLength, nil
		}

		// Slow path: User buffer is too small, use pool for temporary storage
		tempBuf := pool.GetBuffer(totalChunkLen)
		if _, err = io.ReadFull(c.reader, tempBuf[:totalChunkLen]); err != nil {
			pool.PutBuffer(tempBuf)
			return 0, err
		}
		decrypted, err := c.cipherRead.Open(tempBuf[:0], nonceRead, tempBuf[:totalChunkLen], nil)
		if err != nil {
			pool.PutBuffer(tempBuf)
			return 0, protocol.ErrFailAuth
		}
		common.BytesIncLittleEndian(nonceRead)
		if payloadLength == 0 {
			pool.PutBuffer(tempBuf)
			continue
		}

		// Copy to user buffer and store leftovers
		n = copy(b, decrypted)
		if len(decrypted) > n {
			// decrypted has the same backing array (and size-class cap) as
			// tempBuf, but len == payloadLength: filling tempBuf would make the
			// ReusableReader hand the AEAD tag to the caller as plaintext.
			c.bufReader.Fill(decrypted, n)
		} else {
			pool.PutBuffer(tempBuf)
		}
		return n, nil
	}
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

	overhead := (2 + c.cipherConf.TagLen) + c.cipherConf.TagLen

	// Prepare metadata for the first chunk
	var addrMetadata []byte
	if !c.onceWrite {
		var addrStack [512]byte // Large enough for any SOCKS5 address
		aLen, err := socks5.WriteAddrInfoInplace(&c.addr, addrStack[:])
		if err != nil {
			return 0, err
		}
		addrMetadata = addrStack[:aLen]
	}

	// Pre-calculate buffer size, capped at 64 KiB so large writes stay inside
	// the 64 KiB pool class instead of spilling to 72 KiB or unpooled heap.
	const maxWriteBuf = 64 << 10
	totalPlain := len(b) + len(addrMetadata)
	numChunks := (totalPlain + TCPChunkMaxLen - 1) / TCPChunkMaxLen
	if numChunks == 0 {
		numChunks = 1
	} // Ensure at least one chunk for handshake

	totalNeed := 0
	if !c.onceWrite {
		totalNeed += c.cipherConf.SaltLen
	}
	totalNeed += totalPlain + (numChunks * overhead)
	bufSize := totalNeed
	if bufSize > maxWriteBuf {
		bufSize = maxWriteBuf
	}

	buf := pool.GetBuffer(bufSize)
	defer pool.PutBuffer(buf)

	curr := 0
	// 1. Initial Handshake: Salt generation
	if !c.onceWrite {
		salt := buf[curr : curr+c.cipherConf.SaltLen]
		fastrand.Read(salt)
		curr += c.cipherConf.SaltLen
		c.cipherWrite, err = CreateCipher(c.masterKey, salt, c.cipherConf)
		if err != nil {
			return 0, oops.Wrapf(err, "failed to initiate cipher")
		}
	}

	remainingB := b
	isFirstChunk := true
	written := 0
	batchPlain := 0

	// 2. Fragment data into AEAD chunks, flushing whenever the next chunk
	// would exceed bufSize.
	for isFirstChunk || len(remainingB) > 0 {
		// Calculate current chunk payload composition
		var pPrefix []byte
		if isFirstChunk {
			pPrefix = addrMetadata
			isFirstChunk = false
		}

		bLen := min(len(remainingB), TCPChunkMaxLen-len(pPrefix))
		plainLen := len(pPrefix) + bLen
		chunkWireLen := plainLen + overhead
		if curr > 0 && curr+chunkWireLen > len(buf) {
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

		// A. Seal Chunk Length (2 bytes)
		binary.BigEndian.PutUint16(c.lenWriteBuf[:], uint16(plainLen))
		nonceWrite := c.nonceWrite[:c.cipherConf.NonceLen]
		c.cipherWrite.Seal(buf[curr:curr], nonceWrite, c.lenWriteBuf[:], nil)
		curr += 2 + c.cipherConf.TagLen
		common.BytesIncLittleEndian(nonceWrite)

		// B. Seal Payload Chunk (Metadata + Data)
		if len(pPrefix) == 0 {
			// Fast path: seal directly from remainingB into buf without double-copy.
			c.cipherWrite.Seal(buf[curr:curr], nonceWrite, remainingB[:bLen], nil)
			curr += bLen + c.cipherConf.TagLen
			remainingB = remainingB[bLen:]
		} else {
			payloadStart := curr
			curr += copy(buf[curr:], pPrefix)
			if bLen > 0 {
				curr += copy(buf[curr:], remainingB[:bLen])
				remainingB = remainingB[bLen:]
			}
			// In-place encryption: dst and src overlap
			c.cipherWrite.Seal(buf[payloadStart:payloadStart], nonceWrite, buf[payloadStart:curr], nil)
			curr += c.cipherConf.TagLen
		}
		batchPlain += bLen
		common.BytesIncLittleEndian(nonceWrite)
	}

	// 3. Flush remaining batch. The salt and target address ride in the first
	// flush, so the handshake stays uncommitted until that flush completes.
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

type ReusableReader struct {
	data   []byte
	offset int
}

func (r *ReusableReader) Fill(data []byte, consumed int) {
	if r.data != nil && (len(r.data) == 0 || len(data) == 0 || &r.data[0] != &data[0]) {
		r.Reset()
	}
	r.data = data
	r.offset = consumed
}

func (r *ReusableReader) Read(p []byte) int {
	if r.offset >= len(r.data) {
		return 0
	}
	n := copy(p, r.data[r.offset:])
	r.offset += n
	if r.offset >= len(r.data) {
		r.Reset()
	}
	return n
}

func (r *ReusableReader) Reset() {
	if r.data != nil {
		pool.PutBuffer(r.data)
		r.data = nil
	}
	r.offset = 0
}
