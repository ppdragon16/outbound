// Package encryption implements the client (and, for test/orchestration
// parity, the server) side of VLESS Post-Quantum Encryption
// (mlkem768x25519plus), ported from mihomo's transport/vless/encryption,
// which is in turn copied and modified from Xray-core.
//
// The wire format is kept byte-compatible with Xray-core so the outbound
// interoperates with existing servers. Dependencies are adapted to this
// module: stdlib crypto/mlkem (Go 1.24+), lukechampine.com/blake3,
// golang.org/x/sys/cpu and the shared pool package.
package encryption

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
)

type CommonConn struct {
	net.Conn
	UseAES      bool
	Client      *ClientInstance
	UnitedKey   []byte
	PreWrite    []byte
	AEAD        *AEAD
	PeerAEAD    *AEAD
	PeerPadding []byte

	readMu          sync.Mutex
	writeMu         sync.Mutex
	writeBroken     bool
	writeErr        error
	closeOnce       sync.Once
	closeErr        error
	readClosed      atomic.Bool
	reader          *iout.AdaptiveReader
	leftBuf         []byte // pooled ciphertext/plaintext buffer when caller's b was smaller than a record
	leftData        []byte // unread plaintext slice backed by leftBuf
	peerHeader      [5]byte
	serverRandomBuf [16]byte
	serverRandomOff int
	unitedKeyBuf    [96]byte
	preWritePooled  bool
	peerPaddingLen  int
}

func NewCommonConn(conn net.Conn, useAES bool) *CommonConn {
	return &CommonConn{
		Conn:   conn,
		UseAES: useAES,
	}
}

func (c *CommonConn) releaseReadStateLocked() {
	if c.leftBuf != nil {
		pool.PutBuffer(c.leftBuf)
		c.leftBuf = nil
		c.leftData = nil
	}
	if c.reader != nil {
		c.reader.Release()
		c.reader = nil
	}
}

func (c *CommonConn) Close() error {
	c.closeOnce.Do(func() {
		c.readClosed.Store(true)
		_ = c.Conn.SetReadDeadline(time.Now())
		c.closeErr = c.Conn.Close()
		if c.readMu.TryLock() {
			c.releaseReadStateLocked()
			c.readMu.Unlock()
		}
		if c.writeMu.TryLock() {
			if c.preWritePooled && c.PreWrite != nil {
				pool.PutBuffer(c.PreWrite)
				c.PreWrite = nil
				c.preWritePooled = false
			}
			c.writeMu.Unlock()
		}
	})
	return c.closeErr
}

func (c *CommonConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return netproxy.ForwardCloseWrite(c.Conn)
}

func (c *CommonConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeBroken {
		return 0, c.writeErr
	}

	// 5 (header) + 8171 (payload) + 16 (AEAD tag) == 8192 (exact 8 KiB pool class).
	// Coalesce up to 64 KiB (8 full records) into one pooled buffer and issue a
	// single underlying Write syscall per batch.
	const (
		maxChunk           = 8171
		chunkOverhead      = 5 + 16
		maxCoalesceBufSize = 64 << 10
	)
	numChunks := (len(b) + maxChunk - 1) / maxChunk
	preLen := len(c.PreWrite)
	firstChunkLen := len(b)
	if firstChunkLen > maxChunk {
		firstChunkLen = maxChunk
	}
	firstNeed := preLen + firstChunkLen + chunkOverhead
	totalNeed := preLen + len(b) + numChunks*chunkOverhead
	bufSize := totalNeed
	if bufSize > maxCoalesceBufSize {
		bufSize = maxCoalesceBufSize
	}
	if bufSize < firstNeed {
		bufSize = firstNeed
	}
	outBytes := pool.GetBuffer(bufSize)
	defer pool.PutBuffer(outBytes)

	off := 0
	if preLen > 0 {
		off = copy(outBytes, c.PreWrite)
		if c.preWritePooled {
			pool.PutBuffer(c.PreWrite)
			c.preWritePooled = false
		}
		c.PreWrite = nil
	}
	written := 0
	batchPlain := 0
	for n := 0; n < len(b); {
		chunk := b[n:]
		if len(chunk) > maxChunk {
			chunk = chunk[:maxChunk]
		}
		recordLen := chunkOverhead + len(chunk)
		if off > 0 && off+recordLen > len(outBytes) {
			if _, err := iout.WriteFull(c.Conn, outBytes[:off]); err != nil {
				c.writeBroken = true
				c.writeErr = err
				return written, err
			}
			written += batchPlain
			batchPlain = 0
			off = 0
		}
		headerAndData := outBytes[off : off+recordLen]
		EncodeHeader(headerAndData, len(chunk)+16)
		isMax := bytes.Equal(c.AEAD.Nonce[:], MaxNonce)
		c.AEAD.Seal(headerAndData[:5], nil, chunk, headerAndData[:5])
		if isMax {
			c.AEAD = NewAEAD(headerAndData, c.UnitedKey, c.UseAES)
		}
		off += recordLen
		batchPlain += len(chunk)
		n += len(chunk)
	}
	if off > 0 {
		if _, err := iout.WriteFull(c.Conn, outBytes[:off]); err != nil {
			c.writeBroken = true
			c.writeErr = err
			return written, err
		}
	}
	return len(b), nil
}

func (c *CommonConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer func() {
		if c.readClosed.Load() {
			c.releaseReadStateLocked()
		}
		c.readMu.Unlock()
		if c.readClosed.Load() {
			c.readMu.Lock()
			c.releaseReadStateLocked()
			c.readMu.Unlock()
		}
	}()
	if c.readClosed.Load() {
		return 0, net.ErrClosed
	}

	if c.PeerAEAD == nil { // client's 0-RTT
		// Read directly from c.Conn (NOT AdaptiveReader) so XorConn's 16-byte
		// InSkip finishes and PeerCTR is installed before any read-ahead occurs.
		// Persist partial progress across read timeouts so a subsequent Read
		// never loses already-received bytes or leaves XorConn without PeerCTR.
		for c.serverRandomOff < len(c.serverRandomBuf) {
			n, err := c.Conn.Read(c.serverRandomBuf[c.serverRandomOff:])
			c.serverRandomOff += n
			if err != nil {
				if errors.Is(err, io.EOF) && c.serverRandomOff > 0 && c.serverRandomOff < len(c.serverRandomBuf) {
					return 0, io.ErrUnexpectedEOF
				}
				return 0, err
			}
		}
		c.PeerAEAD = NewAEAD(c.serverRandomBuf[:], c.UnitedKey, c.UseAES)
		if xorConn, ok := c.Conn.(*XorConn); ok {
			xorConn.PeerCTR = NewCTR(c.UnitedKey, c.serverRandomBuf[:])
		}
	}
	if len(c.leftData) > 0 {
		n := copy(b, c.leftData)
		c.leftData = c.leftData[n:]
		if len(c.leftData) == 0 {
			pool.PutBuffer(c.leftBuf)
			c.leftBuf = nil
			c.leftData = nil
		}
		return n, nil
	}
	if c.reader == nil {
		c.reader = iout.NewAdaptiveReader(c.Conn)
	}
	if c.peerPaddingLen > 0 { // client's 1-RTT pooled padding drain
		padBuf := pool.GetBuffer(c.peerPaddingLen)
		if _, err := io.ReadFull(c.reader, padBuf); err != nil {
			pool.PutBuffer(padBuf)
			return 0, err
		}
		_, err := c.PeerAEAD.Open(padBuf[:0], nil, padBuf, nil)
		pool.PutBuffer(padBuf)
		if err != nil {
			return 0, err
		}
		c.peerPaddingLen = 0
	} else if c.PeerPadding != nil { // backwards compatibility if caller set PeerPadding directly
		if _, err := io.ReadFull(c.reader, c.PeerPadding); err != nil {
			return 0, err
		}
		if _, err := c.PeerAEAD.Open(c.PeerPadding[:0], nil, c.PeerPadding, nil); err != nil {
			return 0, err
		}
		c.PeerPadding = nil
	}
	peerHeader := &c.peerHeader
	if _, err := io.ReadFull(c.reader, peerHeader[:]); err != nil {
		return 0, err
	}
	l, err := DecodeHeader(peerHeader[:]) // l: 17~17000
	if err != nil {
		if c.Client != nil && errors.Is(err, ErrInvalidHeader) { // client's 0-RTT
			c.Client.RWLock.Lock()
			if bytes.HasPrefix(c.UnitedKey, c.Client.PfsKey) {
				c.Client.Expire = time.Now() // expired
			}
			c.Client.RWLock.Unlock()
			return 0, errors.New("new handshake needed")
		}
		return 0, err
	}
	c.Client = nil

	// Fast path: caller's slice fits ciphertext+tag, so read and decrypt in-place
	// without checking out a pooled buffer or retaining a per-conn rawInput.
	if len(b) >= l {
		peerData := b[:l]
		if _, err := io.ReadFull(c.reader, peerData); err != nil {
			return 0, err
		}
		var newAEAD *AEAD
		if bytes.Equal(c.PeerAEAD.Nonce[:], MaxNonce) {
			newAEAD = NewAEAD(append(peerHeader[:], peerData...), c.UnitedKey, c.UseAES)
		}
		_, err = c.PeerAEAD.Open(b[:0], nil, peerData, peerHeader[:])
		if newAEAD != nil {
			c.PeerAEAD = newAEAD
		}
		if err != nil {
			return 0, err
		}
		return l - 16, nil
	}

	// Slow path: caller's buffer is smaller than ciphertext+tag; borrow from pool.
	buf := pool.GetBuffer(l)
	if _, err := io.ReadFull(c.reader, buf); err != nil {
		pool.PutBuffer(buf)
		return 0, err
	}
	var newAEAD *AEAD
	if bytes.Equal(c.PeerAEAD.Nonce[:], MaxNonce) {
		newAEAD = NewAEAD(append(peerHeader[:], buf...), c.UnitedKey, c.UseAES)
	}
	plain, err := c.PeerAEAD.Open(buf[:0], nil, buf, peerHeader[:])
	if newAEAD != nil {
		c.PeerAEAD = newAEAD
	}
	if err != nil {
		pool.PutBuffer(buf)
		return 0, err
	}
	n := copy(b, plain)
	if n < len(plain) {
		c.leftBuf = buf
		c.leftData = plain[n:]
	} else {
		pool.PutBuffer(buf)
	}
	return n, nil
}

type AEAD struct {
	cipher.AEAD
	Nonce [12]byte
}

func NewAEAD(ctx, key []byte, useAES bool) *AEAD {
	k := pool.GetBuffer(32)
	defer func() {
		clear(k)
		pool.PutBuffer(k)
	}()
	blake3.DeriveKey(k, unsafe.String(unsafe.SliceData(ctx), len(ctx)), key)
	var aead cipher.AEAD
	if useAES {
		block, _ := aes.NewCipher(k)
		aead, _ = cipher.NewGCM(block)
	} else {
		aead, _ = chacha20poly1305.New(k)
	}
	return &AEAD{AEAD: aead}
}

func (a *AEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if nonce == nil {
		nonce = IncreaseNonce(a.Nonce[:])
	}
	return a.AEAD.Seal(dst, nonce, plaintext, additionalData)
}

func (a *AEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if nonce == nil {
		nonce = IncreaseNonce(a.Nonce[:])
	}
	return a.AEAD.Open(dst, nonce, ciphertext, additionalData)
}

func IncreaseNonce(nonce []byte) []byte {
	for i := 0; i < 12; i++ {
		nonce[11-i]++
		if nonce[11-i] != 0 {
			break
		}
	}
	return nonce
}

var MaxNonce = bytes.Repeat([]byte{255}, 12)

func putLength(dst []byte, l int) []byte {
	dst[0] = byte(l >> 8)
	dst[1] = byte(l)
	return dst[:2]
}

func EncodeLength(l int) []byte {
	return []byte{byte(l >> 8), byte(l)}
}

func DecodeLength(b []byte) int {
	return int(b[0])<<8 | int(b[1])
}

func EncodeHeader(h []byte, l int) {
	h[0] = 23
	h[1] = 3
	h[2] = 3
	h[3] = byte(l >> 8)
	h[4] = byte(l)
}

var ErrInvalidHeader = errors.New("invalid header")

func DecodeHeader(h []byte) (l int, err error) {
	l = int(h[3])<<8 | int(h[4])
	if h[0] != 23 || h[1] != 3 || h[2] != 3 {
		l = 0
	}
	if l < 17 || l > 17000 { // TODO: TLSv1.3 max length
		err = fmt.Errorf("%w: %v", ErrInvalidHeader, h[:5]) // DO NOT CHANGE: relied by client's Read()
	}
	return
}

func ParsePadding(padding string, paddingLens, paddingGaps *[][3]int) (err error) {
	if padding == "" {
		return
	}
	maxLen := 0
	for i, s := range strings.Split(padding, ".") {
		x := strings.Split(s, "-")
		if len(x) < 3 || x[0] == "" || x[1] == "" || x[2] == "" {
			return errors.New("invalid padding lenth/gap parameter: " + s)
		}
		y := [3]int{}
		if y[0], err = strconv.Atoi(x[0]); err != nil {
			return
		}
		if y[1], err = strconv.Atoi(x[1]); err != nil {
			return
		}
		if y[2], err = strconv.Atoi(x[2]); err != nil {
			return
		}
		if i == 0 && (y[0] < 100 || y[1] < 18+17 || y[2] < 18+17) {
			return errors.New("first padding length must not be smaller than 35")
		}
		if i%2 == 0 {
			*paddingLens = append(*paddingLens, y)
			maxLen += max(y[1], y[2])
		} else {
			*paddingGaps = append(*paddingGaps, y)
		}
	}
	if maxLen > 18+65535 {
		return errors.New("total padding length must not be larger than 65553")
	}
	return
}

func CreatPadding(paddingLens, paddingGaps [][3]int) (length int, lens []int, gaps []time.Duration) {
	if len(paddingLens) == 0 {
		paddingLens = [][3]int{{100, 111, 1111}, {50, 0, 3333}}
		paddingGaps = [][3]int{{75, 0, 111}}
	}
	for _, y := range paddingLens {
		l := 0
		if y[0] >= int(randBetween(0, 100)) {
			l = int(randBetween(int64(y[1]), int64(y[2])))
		}
		lens = append(lens, l)
		length += l
	}
	for _, y := range paddingGaps {
		gaps = append(gaps, time.Duration(randBetween(int64(y[1]), int64(y[2])))*time.Millisecond)
	}
	return
}

func randBetween(from int64, to int64) int64 {
	if from == to {
		return from
	}

	if to < from {
		from, to = to, from
	}

	return from + rand.Int64N(to-from)
}
