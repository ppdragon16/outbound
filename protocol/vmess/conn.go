package vmess

import (
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
)

// ErrDatagramTooLarge reports a UDP datagram whose sealed frame would not fit
// the 16-bit chunk length field. A datagram is sealed as ONE chunk, so a larger
// one would wrap the field: the peer decodes a bogus length and the stream
// desynchronizes. Rejecting it keeps the failure at the write that caused it.
//
// The rejection carries the datagram-dropped contract
// (netproxy.DatagramDropped, io.ErrShortBuffer as the legacy cause): one
// unserializable datagram must drop alone, and consumers must keep the session
// -- an untyped error reads as a session failure and retires the endpoint.
// (Contract ported from olicesx/outbound 7f939b6.)
var ErrDatagramTooLarge = errors.New("vmess: datagram exceeds the 16-bit chunk length field")

const (
	MaxChunkSize = 1 << 14
	// MaxUDPSize is kept for API compatibility only. It is deliberately NOT
	// the UDP read-path cap anymore: staging datagrams through a buffer of
	// this size silently truncated every larger datagram (see
	// Conn.ReadFromAddrPort).
	MaxUDPSize = 1 << 11
)

type Conn struct {
	net.Conn
	readInitialized bool
	readInitErr     error
	initWrite       sync.Once
	writeInitErr    error
	metadata        Metadata
	cmdKey          []byte
	cmdKeyBuf       [16]byte
	authIDBlock     cipher.Block
	dialTgt         string
	dialTgtResolved atomic.Bool
	dialTgtMu       sync.Mutex
	dialTgtAddrPort netip.AddrPort // lazy resolve, guarded by dialTgtMu

	NewAEAD func(key []byte) (cipher.AEAD, error)

	writeMutex            sync.Mutex
	writeBroken           bool
	writeErr              error
	writeBodyCipher       cipher.AEAD
	writeNonce            chunkNonce
	writeChunkSizeParser  ChunkSizeEncoder
	writePaddingGenerator PaddingLengthGenerator

	readBodyCipher       cipher.AEAD
	readNonce            chunkNonce
	readChunkSizeParser  ChunkSizeDecoder
	readPaddingGenerator PaddingLengthGenerator

	requestBodyKey [16]byte
	requestBodyIV  [16]byte
	requestOptions byte

	responseBodyKey [16]byte
	responseBodyIV  [16]byte
	responseAuth    byte

	readMutex   sync.Mutex
	readSizeBuf [2]byte
	leftToRead  []byte
	indexToRead int
	reader      *iout.AdaptiveReader
	readClosed  atomic.Bool
	closeOnce   sync.Once
	closeErr    error
}

func (c *Conn) Upstream() any { return c.Conn }

func NewConn(conn net.Conn, metadata Metadata, dialTgt string, cmdKey []byte) (c *Conn, err error) {
	return newConnWithAuthBlock(conn, metadata, dialTgt, cmdKey, nil)
}

func newConnWithAuthBlock(conn net.Conn, metadata Metadata, dialTgt string, cmdKey []byte, authIDBlock cipher.Block) (c *Conn, err error) {
	// DO NOT use pool here because Close() cannot interrupt the reading or writing, which will modify the value of the pool buffer.
	c = &Conn{
		Conn:        conn,
		metadata:    metadata,
		authIDBlock: authIDBlock,
		dialTgt:     dialTgt,
	}
	if len(cmdKey) <= len(c.cmdKeyBuf) {
		n := copy(c.cmdKeyBuf[:], cmdKey)
		c.cmdKey = c.cmdKeyBuf[:n]
	} else {
		key := make([]byte, len(cmdKey))
		copy(key, cmdKey)
		c.cmdKey = key
	}
	if metadata.IsClient {
		if err = c.WriteReqHeader(); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *Conn) releaseReadStateLocked() {
	if c.leftToRead != nil {
		pool.PutBuffer(c.leftToRead)
		c.leftToRead = nil
		c.indexToRead = 0
	}
	if c.reader != nil {
		c.reader.Release()
		c.reader = nil
	}
}

func (c *Conn) getReaderLocked() *iout.AdaptiveReader {
	if c.reader == nil {
		c.reader = iout.NewAdaptiveReader(c.Conn)
	}
	return c.reader
}

func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		// Mark closed and wake any blocked Read before recycling pooled read
		// buffers under readMutex. If a Read still holds readMutex, its defer
		// observes readClosed and cleans up safely under the lock.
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

// CloseWrite forwards the half-close to the inner conn so a relay FIN
// propagates through the tunnel as a transport FIN.
func (c *Conn) CloseWrite() error {
	if cw, ok := c.Conn.(netproxy.CloseWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *Conn) chunks(size int) (payloadSize int, numChunks int) {
	payloadSize = MaxChunkSize - c.writeBodyCipher.Overhead() - int(c.writeChunkSizeParser.SizeBytes()) - int(c.writePaddingGenerator.MaxPaddingLen())
	if size%payloadSize == 0 {
		return payloadSize, size / payloadSize
	}
	return payloadSize, size/payloadSize + 1
}

// chunkNonce generates monotonically increasing AEAD nonces in-place without
// per-connection heap closures.
type chunkNonce struct {
	buf   [12]byte
	size  uint8
	count uint16
}

func (n *chunkNonce) init(iv []byte, size int) {
	n.size = uint8(size)
	copy(n.buf[2:size], iv[2:])
	n.count = 0
}

func (n *chunkNonce) next() []byte {
	binary.BigEndian.PutUint16(n.buf[:2], n.count)
	n.count++
	return n.buf[:n.size]
}

func (c *Conn) initWriteChunkCodec(iv []byte) {
	if ContainOption(c.requestOptions, OptionChunkLengthMasking) {
		p := NewShakeSizeParser(iv)
		c.writeChunkSizeParser = p
		if ContainOption(c.requestOptions, OptionGlobalPadding) {
			c.writePaddingGenerator = p
		} else {
			c.writePaddingGenerator = PlainPaddingGenerator{}
		}
	} else {
		c.writeChunkSizeParser = PlainChunkSizeParser{}
		c.writePaddingGenerator = PlainPaddingGenerator{}
	}
	c.writeNonce.init(iv, c.writeBodyCipher.NonceSize())
}

func (c *Conn) initReadChunkCodec(iv []byte) {
	if ContainOption(c.requestOptions, OptionChunkLengthMasking) {
		p := NewShakeSizeParser(iv)
		c.readChunkSizeParser = p
		if ContainOption(c.requestOptions, OptionGlobalPadding) {
			c.readPaddingGenerator = p
		} else {
			c.readPaddingGenerator = PlainPaddingGenerator{}
		}
	} else {
		c.readChunkSizeParser = PlainChunkSizeParser{}
		c.readPaddingGenerator = PlainPaddingGenerator{}
	}
	c.readNonce.init(iv, c.readBodyCipher.NonceSize())
}

// sealInto packs b into dst (which must have capacity for SizeBytes + Overhead + MaxPaddingLen + len(b))
// and returns the sealed subslice.
func (c *Conn) sealInto(dst, b []byte) []byte {
	sizeSize := int(c.writeChunkSizeParser.SizeBytes())
	encryptedSize := len(b) + c.writeBodyCipher.Overhead()
	paddingSize := int(c.writePaddingGenerator.NextPaddingLen())
	totalLen := sizeSize + encryptedSize + paddingSize

	data := dst[:totalLen]
	c.writeChunkSizeParser.Encode(uint16(encryptedSize+paddingSize), data)
	c.writeBodyCipher.Seal(data[sizeSize:sizeSize], c.writeNonce.next(), b, nil)
	if paddingSize > 0 {
		fastrand.Read(data[totalLen-paddingSize:])
	}
	return data
}

// writeSingleChunk seals a single chunk (optionally preceded by preWrite) into
// one pooled buffer and writes it in a single underlying WriteFull call.
func (c *Conn) writeSingleChunk(b []byte, preWrite []byte) error {
	maxChunkOverhead := int(c.writeChunkSizeParser.SizeBytes()) + c.writeBodyCipher.Overhead() + int(c.writePaddingGenerator.MaxPaddingLen())
	buf := pool.GetBuffer(len(preWrite) + len(b) + maxChunkOverhead)
	defer pool.PutBuffer(buf)
	off := copy(buf, preWrite)
	sealed := c.sealInto(buf[off:], b)
	if _, err := iout.WriteFull(c.Conn, buf[:off+len(sealed)]); err != nil {
		c.writeBroken = true
		c.writeErr = err
		return err
	}
	return nil
}

// writeStream splits b into chunks of payloadSize, coalescing multiple AEAD
// chunks (plus optional preWrite) into a single pooled buffer up to 64 KiB so
// bulk writes issue one underlying Write syscall per batch.
func (c *Conn) writeStream(b []byte, preWrite []byte) (n int, err error) {
	const maxCoalesceBufSize = 64 << 10

	payloadSize, numChunks := c.chunks(len(b))
	maxChunkOverhead := int(c.writeChunkSizeParser.SizeBytes()) + c.writeBodyCipher.Overhead() + int(c.writePaddingGenerator.MaxPaddingLen())
	firstChunkLen := min(payloadSize, len(b))
	minBufSize := len(preWrite) + firstChunkLen + maxChunkOverhead
	totalMaxNeed := len(preWrite) + len(b) + numChunks*maxChunkOverhead
	bufSize := totalMaxNeed
	if bufSize > maxCoalesceBufSize {
		bufSize = maxCoalesceBufSize
	}
	if bufSize < minBufSize {
		bufSize = minBufSize
	}
	buf := pool.GetBuffer(bufSize)
	defer pool.PutBuffer(buf)

	off := 0
	batchPlain := 0
	if len(preWrite) > 0 {
		off = copy(buf, preWrite)
	}
	written := 0
	for written < len(b) {
		chunkLen := min(payloadSize, len(b)-written)
		if off > 0 && off+chunkLen+maxChunkOverhead > len(buf) {
			if _, err = iout.WriteFull(c.Conn, buf[:off]); err != nil {
				c.writeBroken = true
				c.writeErr = err
				return n, err
			}
			n += batchPlain
			off = 0
			batchPlain = 0
		}
		sealed := c.sealInto(buf[off:], b[written:written+chunkLen])
		off += len(sealed)
		written += chunkLen
		batchPlain += chunkLen
	}
	if off > 0 {
		if _, err = iout.WriteFull(c.Conn, buf[:off]); err != nil {
			c.writeBroken = true
			c.writeErr = err
			return n, err
		}
		n += batchPlain
	}
	return n, nil
}

// writePacketWithPrefix seals prefix+p into one pooled buffer and writes it in
// a single WriteFull call (eliminating the extra PacketAddr staging buffer).
func (c *Conn) writePacketWithPrefix(prefix, p []byte) (int, error) {
	c.writeMutex.Lock()
	defer c.writeMutex.Unlock()
	if c.writeBroken {
		return 0, c.writeErr
	}
	var encRespHeader []byte
	var initErr error
	if c.metadata.IsClient {
		if err := c.WriteReqHeader(); err != nil {
			return 0, err
		}
	} else {
		c.initWrite.Do(func() {
			defer func() { c.writeInitErr = initErr }()
			header := RespHeaderFromPool(c.responseAuth)
			defer pool.PutBuffer(header)
			encRespHeader, initErr = c.EncryptRespHeaderFromPool(header)
			if initErr != nil {
				return
			}
			if c.writeBodyCipher, initErr = c.NewAEAD(c.responseBodyKey[:]); initErr != nil {
				return
			}
			c.initWriteChunkCodec(c.responseBodyIV[:])
		})
		if len(encRespHeader) != 0 {
			defer pool.PutBuffer(encRespHeader)
		}
		if initErr == nil {
			initErr = c.writeInitErr
		}
		if initErr != nil {
			return 0, initErr
		}
	}
	plainLen := len(prefix) + len(p)
	overhead := c.writeBodyCipher.Overhead()
	maxPad := int(c.writePaddingGenerator.MaxPaddingLen())
	if plainLen+overhead+maxPad > math.MaxUint16 {
		if len(encRespHeader) > 0 {
			if _, werr := iout.WriteFull(c.Conn, encRespHeader); werr != nil {
				c.writeBroken = true
				c.writeErr = werr
				return 0, werr
			}
		}
		return 0, fmt.Errorf("%w (%d bytes sealed): %w",
			ErrDatagramTooLarge, plainLen, netproxy.DatagramDropped(io.ErrShortBuffer))
	}
	sizeSize := int(c.writeChunkSizeParser.SizeBytes())
	encryptedSize := plainLen + overhead
	paddingSize := int(c.writePaddingGenerator.NextPaddingLen())
	totalLen := len(encRespHeader) + sizeSize + encryptedSize + paddingSize
	buf := pool.GetBuffer(totalLen)
	defer pool.PutBuffer(buf)

	hdrLen := copy(buf, encRespHeader)
	copy(buf[hdrLen+sizeSize:], prefix)
	copy(buf[hdrLen+sizeSize+len(prefix):], p)
	c.writeChunkSizeParser.Encode(uint16(encryptedSize+paddingSize), buf[hdrLen:totalLen])
	c.writeBodyCipher.Seal(buf[hdrLen+sizeSize:hdrLen+sizeSize], c.writeNonce.next(), buf[hdrLen+sizeSize:hdrLen+sizeSize+plainLen], nil)
	if paddingSize > 0 {
		fastrand.Read(buf[totalLen-paddingSize : totalLen])
	}
	if _, err := iout.WriteFull(c.Conn, buf[:totalLen]); err != nil {
		c.writeBroken = true
		c.writeErr = err
		return 0, err
	}
	return len(p), nil
}

// writePacket simply seal every buffer of mb and write.
func (c *Conn) writePacket(b []byte, preWrite []byte) (n int, err error) {
	// A UDP datagram rides in a single chunk whose length field is 16 bits
	// (plus the cipher overhead and padding). Sealing an oversized datagram
	// would wrap that field silently — the peer decodes a bogus length and the
	// stream desynchronizes — so reject it with a typed error. MaxPaddingLen is
	// the conservative bound because the generator's actual padding is consumed
	// by the seal itself.
	if len(b)+int(c.writeBodyCipher.Overhead())+int(c.writePaddingGenerator.MaxPaddingLen()) > math.MaxUint16 {
		return 0, fmt.Errorf("%w (%d bytes sealed): %w",
			ErrDatagramTooLarge, len(b), netproxy.DatagramDropped(io.ErrShortBuffer))
	}
	if err = c.writeSingleChunk(b, preWrite); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *Conn) InitContext(instructionData []byte) error {
	if len(instructionData) < 36 {
		return fmt.Errorf("vmess: instruction data too short: %d", len(instructionData))
	}
	c.responseAuth = instructionData[33]
	copy(c.requestBodyIV[:], instructionData[1:])
	copy(c.requestBodyKey[:], instructionData[17:])
	tmp := sha256.Sum256(c.requestBodyIV[:])
	copy(c.responseBodyIV[:], tmp[:16])
	tmp = sha256.Sum256(c.requestBodyKey[:])
	copy(c.responseBodyKey[:], tmp[:16])
	if c.metadata.Cipher == "" {
		ciph, err := ParseCipherFromSecurity(instructionData[35] & 0xf)
		if err != nil {
			return err
		}
		c.metadata.Cipher = string(ciph)
	}
	newAEAD, ok := NewCipherMapper[Cipher(c.metadata.Cipher)]
	if !ok {
		return fmt.Errorf("unexpected cipher: %v", c.metadata.Cipher)
	}
	c.NewAEAD = newAEAD
	c.requestOptions = instructionData[34]
	return nil
}

func (c *Conn) WriteReqHeader() (err error) {
	c.initWrite.Do(func() {
		defer func() { c.writeInitErr = err }()
		instructionData := ReqInstructionDataFromPool(c.metadata)
		defer pool.PutBuffer(instructionData)

		if err = c.InitContext(instructionData); err != nil {
			return
		}

		var header []byte
		if header, err = encryptReqHeaderFromPoolWithBlock(instructionData, c.cmdKey, c.authIDBlock); err != nil {
			return
		}
		defer pool.PutBuffer(header)
		if c.writeBodyCipher, err = c.NewAEAD(c.requestBodyKey[:]); err != nil {
			return
		}
		c.initWriteChunkCodec(c.requestBodyIV[:])
		_, err = iout.WriteFull(c.Conn, header)
	})
	// The once has already run: a failed init must surface on every call,
	// or later writes proceed with nil cipher state and panic.
	if err == nil {
		err = c.writeInitErr
	}
	return err
}

func (c *Conn) resolveDialTgtAddrPort() (netip.AddrPort, error) {
	if c.dialTgtResolved.Load() {
		return c.dialTgtAddrPort, nil
	}
	c.dialTgtMu.Lock()
	defer c.dialTgtMu.Unlock()
	if !c.dialTgtAddrPort.IsValid() {
		if ap, err := netip.ParseAddrPort(c.dialTgt); err == nil {
			c.dialTgtAddrPort = unmapAddrPort(ap)
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), protocol.DatapathResolveTimeout)
			tgt, err := common.ResolveUDPAddrContext(ctx, c.dialTgt)
			cancel()
			if err != nil {
				return netip.AddrPort{}, err
			}
			c.dialTgtAddrPort = unmapAddrPort(tgt.AddrPort())
		}
		c.dialTgtResolved.Store(true)
	}
	return c.dialTgtAddrPort, nil
}

func (c *Conn) Write(b []byte) (n int, err error) {
	if c.metadata.IsPacketAddr() {
		ap, err := c.resolveDialTgtAddrPort()
		if err != nil {
			return 0, err
		}
		return c.WriteToAddrPort(b, ap)
	} else {
		return c.write(b)
	}
}

// unmapAddrPort normalizes the v4-in-v6 form a 16-byte net.IP yields
// (::ffff:a.b.c.d). Without this, fixed-target datagram sources report as
// [::ffff:a.b.c.d]:p instead of the canonical a.b.c.d:p, and packet-addr
// writes would encode an IPv4 target with the IPv6 address type. Unmap is
// the identity for IPv6 and clean IPv4 addresses, so only the mapped form
// changes.
func unmapAddrPort(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// Writes data to the connection. Empty b should be written before closing the connection to indicate the terminal.
func (c *Conn) write(b []byte) (n int, err error) {
	c.writeMutex.Lock()
	defer c.writeMutex.Unlock()
	if c.writeBroken {
		return 0, c.writeErr
	}
	var encRespHeader []byte
	c.initWrite.Do(func() {
		defer func() { c.writeInitErr = err }()
		if !c.metadata.IsClient {
			header := RespHeaderFromPool(c.responseAuth)
			defer pool.PutBuffer(header)
			encRespHeader, err = c.EncryptRespHeaderFromPool(header)
			if err != nil {
				return
			}
			if c.writeBodyCipher, err = c.NewAEAD(c.responseBodyKey[:]); err != nil {
				return
			}
			c.initWriteChunkCodec(c.responseBodyIV[:])
		}
	})
	if len(encRespHeader) != 0 {
		defer pool.PutBuffer(encRespHeader)
	}
	if err == nil {
		err = c.writeInitErr
	}
	if err != nil {
		return 0, err
	}
	if len(b) == 0 {
		return 0, c.writeSingleChunk(nil, encRespHeader)
	}
	//log.Trace("vmess: write len(b)=%v", len(b))
	switch c.metadata.Network {
	case "tcp":
		return c.writeStream(b, encRespHeader)
	case "udp":
		return c.writePacket(b, encRespHeader)
	default:
		return 0, fmt.Errorf("unsupported network (instruction cmd): %v", c.metadata.Network)
	}
}

func (c *Conn) Read(b []byte) (n int, err error) {
	if c.metadata.IsPacketAddr() {
		n, _, err = c.ReadFromAddrPort(b)
		return n, err
	} else {
		return c.read(b)
	}
}

func (c *Conn) read(b []byte) (n int, err error) {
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
	if err = c.ensureReadInitLocked(); err != nil {
		return 0, err
	}
	if b == nil {
		return 0, nil
	}
	if c.readNonce.size == 0 {
		// did not initiate successfully
		return 0, net.ErrClosed
	}

	// dump unread data
	if c.indexToRead < len(c.leftToRead) {
		n = copy(b, c.leftToRead[c.indexToRead:])
		c.indexToRead += n
		if c.indexToRead >= len(c.leftToRead) {
			// put the buf back and clear ownership so Close() cannot double-put it
			pool.PutBuffer(c.leftToRead)
			c.leftToRead = nil
			c.indexToRead = 0
		}
		return n, nil
	}

	size, padding, err := c.readSize()
	if err != nil {
		return 0, err
	}
	minSize := c.readBodyCipher.Overhead() + int(padding)
	if int(size) < minSize {
		return 0, fmt.Errorf("vmess: invalid chunk size %d (minimum %d)", size, minSize)
	}
	// terminal signal
	if int(size) == minSize {
		return 0, io.EOF
	}
	// Fast path: decrypt directly into caller's buffer b when it fits the full
	// encrypted chunk + padding, eliminating pool round-trip and 16 KiB copy.
	r := c.getReaderLocked()
	if len(b) >= int(size) {
		target := b[:int(size)]
		if _, err = io.ReadFull(r, target); err != nil {
			return 0, err
		}
		out, err := c.readBodyCipher.Open(b[:0], c.readNonce.next(), target[:int(size)-int(padding)], nil)
		if err != nil {
			return 0, err
		}
		return len(out), nil
	}
	chunk := pool.GetBuffer(int(size))
	if _, err = io.ReadFull(r, chunk); err != nil {
		pool.PutBuffer(chunk)
		return 0, err
	}
	out, err := c.readBodyCipher.Open(chunk[:0], c.readNonce.next(), chunk[:int(size)-int(padding)], nil)
	if err != nil {
		pool.PutBuffer(chunk)
		return 0, err
	}
	n = copy(b, out)
	if n < len(out) {
		// wait for the next read
		c.leftToRead = out
		c.indexToRead = n
	} else {
		// full reading. put the buf back
		pool.PutBuffer(chunk)
	}
	return n, nil
}

func (c *Conn) Metadata() Metadata {
	return c.metadata
}

// readSize reads the size and padding from Conn. size=encryptedSize+padding
func (c *Conn) readSize() (size uint16, padding uint16, err error) {
	// SizeBytes is always 2 (ShakeSizeParser/PlainChunkSizeParser): reuse the
	// embedded struct field to avoid per-chunk heap escape via io.ReadFull.
	if _, err := io.ReadFull(c.getReaderLocked(), c.readSizeBuf[:]); err != nil {
		return 0, 0, err
	}
	padding = c.readPaddingGenerator.NextPaddingLen()
	size, err = c.readChunkSizeParser.Decode(c.readSizeBuf[:])
	if err != nil {
		return size, padding, err
	}
	return size, padding, nil
}

// ensureReadInitLocked initializes the read-side cipher state under c.readMutex.
// If the first read times out before any response header bytes arrive, the
// initialization remains retryable on a subsequent Read instead of permanently
// wedging the connection.
func (c *Conn) ensureReadInitLocked() error {
	if c.readInitialized {
		return nil
	}
	if c.readInitErr != nil {
		return c.readInitErr
	}
	r := c.getReaderLocked()
	var err error
	if c.metadata.IsClient {
		bufSize := pool.GetBuffer(18) // 2+16
		defer pool.PutBuffer(bufSize)
		var n int
		if n, err = io.ReadFull(r, bufSize); err != nil {
			if n == 0 && isTimeoutErr(err) {
				return err
			}
			c.readInitErr = fmt.Errorf("failed to read response header length: %w", err)
			return c.readInitErr
		}
		var ciph cipher.AEAD
		var derived [32]byte
		kdfInto(&derived, c.responseBodyKey[:], kdfSaltAEADRespHeaderLenKey)
		if ciph, err = NewAesGcm(derived[:16]); err != nil {
			c.readInitErr = err
			return err
		}
		kdfInto(&derived, c.responseBodyIV[:], kdfSaltAEADRespHeaderLenIV)
		if _, err = ciph.Open(bufSize[:0], derived[:12], bufSize, nil); err != nil {
			c.readInitErr = fmt.Errorf("failed to decrypt response header length: %w", err)
			return c.readInitErr
		}
		headerSize := binary.BigEndian.Uint16(bufSize[:2])
		if headerSize < 4 {
			c.readInitErr = fmt.Errorf("invalid response header size: %d", headerSize)
			return c.readInitErr
		}
		buf := pool.GetBuffer(int(headerSize) + 16)
		defer pool.PutBuffer(buf)
		if _, err = io.ReadFull(r, buf); err != nil {
			c.readInitErr = fmt.Errorf("failed to read response header: %w", err)
			return c.readInitErr
		}
		kdfInto(&derived, c.responseBodyKey[:], kdfSaltAEADRespHeaderPayloadKey)
		if ciph, err = NewAesGcm(derived[:16]); err != nil {
			c.readInitErr = err
			return err
		}
		kdfInto(&derived, c.responseBodyIV[:], kdfSaltAEADRespHeaderPayloadIV)
		if _, err = ciph.Open(buf[:0], derived[:12], buf, nil); err != nil {
			c.readInitErr = fmt.Errorf("failed to decrypt response header: %w", err)
			return c.readInitErr
		}
		if buf[0] != c.responseAuth {
			c.readInitErr = fmt.Errorf("unexpected response auth: %v, expect %v", buf[0], c.responseAuth)
			return c.readInitErr
		}
		respCmd := buf[2]
		if respCmd != 0 {
			c.readInitErr = fmt.Errorf("unexpected response command: %v", respCmd)
			return c.readInitErr
		}
		if c.readBodyCipher, err = c.NewAEAD(c.responseBodyKey[:]); err != nil {
			c.readInitErr = err
			return err
		}
		c.initReadChunkCodec(c.responseBodyIV[:])
	} else {
		// assume that EAuthID has been read
		buf := pool.GetBuffer(26) // len(2) + tag(16) + connection_nonce(8)
		defer pool.PutBuffer(buf)
		var n int
		if n, err = io.ReadFull(r, buf); err != nil {
			if n == 0 && isTimeoutErr(err) {
				return err
			}
			c.readInitErr = fmt.Errorf("failed to read ALength and ConnectionNonce: %w", err)
			return c.readInitErr
		}
		connectionNonce := buf[18:26]
		c.cmdKey = c.metadata.authedCmdKey[:]
		var ciph cipher.AEAD
		var derived [32]byte
		kdfInto(&derived, c.cmdKey, kdfSaltVMessHeaderPayloadLengthAEADKey, c.metadata.authedEAuthID[:], connectionNonce)
		if ciph, err = NewAesGcm(derived[:16]); err != nil {
			c.readInitErr = err
			return err
		}
		kdfInto(&derived, c.cmdKey, kdfSaltVMessHeaderPayloadLengthAEADIV, c.metadata.authedEAuthID[:], connectionNonce)
		if _, err = ciph.Open(buf[:0], derived[:12], buf[:18], c.metadata.authedEAuthID[:]); err != nil {
			c.readInitErr = fmt.Errorf("failed to decrypt request header length: %w", err)
			return c.readInitErr
		}
		lenInstruction := binary.BigEndian.Uint16(buf)

		instructionData := pool.GetBuffer(int(lenInstruction) + 16)
		defer pool.PutBuffer(instructionData)
		if _, err = io.ReadFull(r, instructionData); err != nil {
			c.readInitErr = fmt.Errorf("failed to read instruction data: %w", err)
			return c.readInitErr
		}
		kdfInto(&derived, c.cmdKey, kdfSaltVMessHeaderPayloadAEADKey, c.metadata.authedEAuthID[:], connectionNonce)
		if ciph, err = NewAesGcm(derived[:16]); err != nil {
			c.readInitErr = err
			return err
		}
		kdfInto(&derived, c.cmdKey, kdfSaltVMessHeaderPayloadAEADIV, c.metadata.authedEAuthID[:], connectionNonce)
		if _, err = ciph.Open(instructionData[:0], derived[:12], instructionData, c.metadata.authedEAuthID[:]); err != nil {
			c.readInitErr = fmt.Errorf("failed to decrypt request header: %w", err)
			return c.readInitErr
		}
		if err = c.InitContext(instructionData[:lenInstruction]); err != nil {
			c.readInitErr = err
			return err
		}
		if err = c.metadata.CompleteFromInstructionData(instructionData[:lenInstruction]); err != nil {
			c.readInitErr = err
			return err
		}
		c.dialTgt = net.JoinHostPort(c.metadata.Hostname, strconv.Itoa(int(c.metadata.Port)))

		if c.readBodyCipher, err = c.NewAEAD(c.requestBodyKey[:]); err != nil {
			c.readInitErr = err
			return err
		}
		c.initReadChunkCodec(c.requestBodyIV[:])
	}
	c.readInitialized = true
	return nil
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (c *Conn) readWholeChunkFromPool() (b []byte, err error) {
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
		return nil, net.ErrClosed
	}
	if err = c.ensureReadInitLocked(); err != nil {
		return nil, err
	}
	if c.readNonce.size == 0 {
		return nil, net.ErrClosed
	}
	if c.indexToRead < len(c.leftToRead) {
		rem := c.leftToRead[c.indexToRead:]
		out := pool.GetBuffer(len(rem))
		copy(out, rem)
		pool.PutBuffer(c.leftToRead)
		c.leftToRead = nil
		c.indexToRead = 0
		return out, nil
	}
	return c.readChunkFromPool()
}

func (c *Conn) readPacketInto(p []byte) (n int, addr netip.AddrPort, needResolve bool, err error) {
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
		return 0, netip.AddrPort{}, false, net.ErrClosed
	}
	if err = c.ensureReadInitLocked(); err != nil {
		return 0, netip.AddrPort{}, false, err
	}
	if c.readNonce.size == 0 {
		return 0, netip.AddrPort{}, false, net.ErrClosed
	}

	var chunk []byte
	var pooled bool
	var fromLeft bool
	if c.indexToRead < len(c.leftToRead) {
		fromLeft = true
		chunk = c.leftToRead[c.indexToRead:]
		defer func() {
			pool.PutBuffer(c.leftToRead)
			c.leftToRead = nil
			c.indexToRead = 0
		}()
	} else {
		size, padding, err := c.readSize()
		if err != nil {
			return 0, netip.AddrPort{}, false, err
		}
		minSize := c.readBodyCipher.Overhead() + int(padding)
		if int(size) < minSize {
			return 0, netip.AddrPort{}, false, fmt.Errorf("vmess: invalid chunk size %d (minimum %d)", size, minSize)
		}
		if int(size) == minSize {
			return 0, netip.AddrPort{}, false, io.EOF
		}
		if len(p) >= int(size) {
			target := p[:int(size)]
			if _, err = io.ReadFull(c.getReaderLocked(), target); err != nil {
				return 0, netip.AddrPort{}, false, err
			}
			chunk, err = c.readBodyCipher.Open(p[:0], c.readNonce.next(), target[:int(size)-int(padding)], nil)
			if err != nil {
				return 0, netip.AddrPort{}, false, err
			}
		} else {
			raw := pool.GetBuffer(int(size))
			if _, err = io.ReadFull(c.getReaderLocked(), raw); err != nil {
				pool.PutBuffer(raw)
				return 0, netip.AddrPort{}, false, err
			}
			chunk, err = c.readBodyCipher.Open(raw[:0], c.readNonce.next(), raw[:int(size)-int(padding)], nil)
			if err != nil {
				pool.PutBuffer(raw)
				return 0, netip.AddrPort{}, false, err
			}
			pooled = true
			defer pool.PutBuffer(raw)
		}
	}

	if c.metadata.IsPacketAddr() {
		if len(chunk) == 0 {
			return 0, netip.AddrPort{}, false, netproxy.DatagramDropped(fmt.Errorf("not enough data to read for PacketAddr"))
		}
		addrTyp, address, err := ExtractPacketAddr(chunk)
		if err != nil {
			return 0, netip.AddrPort{}, false, netproxy.DatagramDropped(err)
		}
		payload := chunk[PacketAddrLength(addrTyp):]
		if len(payload) > len(p) {
			return 0, address, false, netproxy.DatagramDropped(io.ErrShortBuffer)
		}
		return copy(p, payload), address, false, nil
	}
	if len(chunk) > len(p) {
		return 0, netip.AddrPort{}, false, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	if pooled || fromLeft || (len(chunk) > 0 && &chunk[0] != &p[0]) {
		return copy(p, chunk), netip.AddrPort{}, true, nil
	}
	return len(chunk), netip.AddrPort{}, true, nil
}

func (c *Conn) readChunkFromPool() (b []byte, err error) {
	size, padding, err := c.readSize()
	if err != nil {
		return nil, err
	}
	minSize := c.readBodyCipher.Overhead() + int(padding)
	if int(size) < minSize {
		return nil, fmt.Errorf("vmess: invalid chunk size %d (minimum %d)", size, minSize)
	}
	// terminal signal
	if int(size) == minSize {
		return nil, io.EOF
	}
	b = pool.GetBuffer(int(size))
	if _, err = io.ReadFull(c.getReaderLocked(), b); err != nil {
		pool.PutBuffer(b)
		return nil, err
	}
	out, err := c.readBodyCipher.Open(b[:0], c.readNonce.next(), b[:len(b)-int(padding)], nil)
	if err != nil {
		pool.PutBuffer(b)
		return nil, err
	}
	return out, nil
}

func (c *Conn) EncryptRespHeaderFromPool(header []byte) (b []byte, err error) {
	buf := pool.GetBuffer(34 + len(header)) // length(2) + tag(16) + len(header) + tag(16)
	var derived [32]byte

	kdfInto(&derived, c.responseBodyKey[:], kdfSaltAEADRespHeaderLenKey)
	ciph, err := NewAesGcm(derived[:16])
	if err != nil {
		pool.PutBuffer(buf)
		return
	}
	binary.BigEndian.PutUint16(buf, uint16(len(header)))
	kdfInto(&derived, c.responseBodyIV[:], kdfSaltAEADRespHeaderLenIV)
	ciph.Seal(buf[:0], derived[:12], buf[:2], nil)

	kdfInto(&derived, c.responseBodyKey[:], kdfSaltAEADRespHeaderPayloadKey)
	ciph, err = NewAesGcm(derived[:16])
	if err != nil {
		pool.PutBuffer(buf)
		return
	}
	kdfInto(&derived, c.responseBodyIV[:], kdfSaltAEADRespHeaderPayloadIV)
	ciph.Seal(buf[18:18], derived[:12], header, nil)

	return buf, nil
}
