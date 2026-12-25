package shadowtls

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
)

func generateSessionID(password string) TLSSessionIDGeneratorFunc {
	return func(clientHello []byte, sessionID []byte) error {
		const sessionIDStart = 1 + 3 + 2 + tlsRandomSize + 1
		if len(clientHello) < sessionIDStart+tlsSessionIDSize || len(sessionID) < tlsSessionIDSize {
			return errors.New("shadow-tls: unexpected ClientHello length")
		}
		if _, err := rand.Read(sessionID[:tlsSessionIDSize-hmacSize]); err != nil {
			return err
		}
		for i := tlsSessionIDSize - hmacSize; i < tlsSessionIDSize; i++ {
			sessionID[i] = 0
		}
		h := hmac.New(sha1.New, []byte(password))
		_, _ = h.Write(clientHello[:sessionIDStart])
		_, _ = h.Write(sessionID[:tlsSessionIDSize])
		_, _ = h.Write(clientHello[sessionIDStart+tlsSessionIDSize:])
		var sum [sha1.Size]byte
		copy(sessionID[tlsSessionIDSize-hmacSize:], h.Sum(sum[:0])[:hmacSize])
		return nil
	}
}

type TLSSessionIDGeneratorFunc func(clientHello []byte, sessionID []byte) error

type streamWrapper struct {
	net.Conn
	password     string
	pending      []byte
	serverRandom []byte
	readHMAC     hash.Hash
	readHMACKey  []byte
	isTLS13      bool
	authorized   bool
	detached     bool
}

func newStreamWrapper(conn net.Conn, password string) *streamWrapper {
	return &streamWrapper{Conn: conn, password: password}
}

// detach disconnects streamWrapper from the underlying conn so uconn.Close()
// can recycle utls pooled buffers without sending close_notify or closing conn.
func (c *streamWrapper) detach() {
	c.detached = true
}

func (c *streamWrapper) Write(b []byte) (int, error) {
	if c.detached {
		return len(b), nil
	}
	return c.Conn.Write(b)
}

func (c *streamWrapper) Close() error {
	if c.detached {
		return nil
	}
	return c.Conn.Close()
}

func (c *streamWrapper) SetDeadline(t time.Time) error {
	if c.detached {
		return nil
	}
	return c.Conn.SetDeadline(t)
}

func (c *streamWrapper) SetReadDeadline(t time.Time) error {
	if c.detached {
		return nil
	}
	return c.Conn.SetReadDeadline(t)
}

func (c *streamWrapper) SetWriteDeadline(t time.Time) error {
	if c.detached {
		return nil
	}
	return c.Conn.SetWriteDeadline(t)
}

func (c *streamWrapper) Authorized() (bool, bool, []byte, hash.Hash) {
	return c.isTLS13, c.authorized, c.serverRandom, c.readHMAC
}

func (c *streamWrapper) Read(p []byte) (int, error) {
	if len(c.pending) > 0 {
		return c.readPending(p), nil
	}
	frame, err := readFrame(c.Conn)
	if err != nil {
		return 0, err
	}
	switch frame[0] {
	case handshake:
		// Mirror the server's one-shot seed: only initialize the HMAC chain on the first
		// ServerHello so a TLS 1.3 HelloRetryRequest (RFC 8446 section 4.1.4) aligns both peers.
		if len(frame) >= serverRandomIndex+tlsRandomSize && frame[tlsHeaderSize] == serverHello && c.readHMAC == nil {
			c.serverRandom = append([]byte(nil), frame[serverRandomIndex:serverRandomIndex+tlsRandomSize]...)
			c.readHMAC = hmac.New(sha1.New, []byte(c.password))
			_, _ = c.readHMAC.Write(c.serverRandom)
			c.readHMACKey = kdf(c.password, c.serverRandom)
			c.isTLS13 = isServerHelloSupportTLS13(frame)
			c.authorized = !c.isTLS13
		}
	case applicationData:
		c.authorized = false
		if len(frame) > tlsHMACHeaderSize && c.readHMAC != nil {
			_, _ = c.readHMAC.Write(frame[tlsHMACHeaderSize:])
			var sum [sha1.Size]byte
			if !hmac.Equal(c.readHMAC.Sum(sum[:0])[:hmacSize], frame[tlsHeaderSize:tlsHMACHeaderSize]) {
				return 0, errors.New("shadow-tls v3: HMAC mismatch, possible data corruption")
			}
			xorSlice(frame[tlsHMACHeaderSize:], c.readHMACKey)
			copy(frame[hmacSize:hmacSize+tlsHeaderSize], frame[:tlsHeaderSize])
			frame = frame[hmacSize:]
			binary.BigEndian.PutUint16(frame[3:5], uint16(len(frame)-tlsHeaderSize))
			c.authorized = true
		}
	}
	c.pending = frame
	return c.readPending(p), nil
}

func (c *streamWrapper) readPending(p []byte) int {
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n
}

type verifiedConn struct {
	net.Conn
	readMu      sync.Mutex
	writeMu     sync.Mutex
	writeBroken bool
	writeErr    error
	closeOnce   sync.Once
	closeErr   error
	readClosed atomic.Bool
	reader     *iout.AdaptiveReader
	hmacAdd    hash.Hash
	hmacVerify hash.Hash
	hmacIgnore hash.Hash
	pending    []byte
	readBuffer []byte
	readHdr    [tlsHeaderSize]byte
	readSum    [sha1.Size]byte
	readTarget int
	readOffset int
	writeHdr   [tlsHMACHeaderSize]byte
	writeSum   [sha1.Size]byte
	writeVec   [2][]byte
}

func newVerifiedConn(conn net.Conn, hmacAdd, hmacVerify, hmacIgnore hash.Hash) *verifiedConn {
	return &verifiedConn{
		Conn:       conn,
		hmacAdd:    hmacAdd,
		hmacVerify: hmacVerify,
		hmacIgnore: hmacIgnore,
	}
}

func (c *verifiedConn) releaseReadBufferLocked() {
	if c.readBuffer != nil {
		pool.PutBuffer(c.readBuffer)
		c.readBuffer = nil
	}
	c.pending = nil
}

func (c *verifiedConn) releaseReaderLocked() {
	if c.reader != nil {
		c.reader.Release()
		c.reader = nil
	}
	c.releaseReadBufferLocked()
	c.readOffset = 0
	c.readTarget = 0
}

func (c *verifiedConn) Close() error {
	c.closeOnce.Do(func() {
		c.readClosed.Store(true)
		_ = c.Conn.SetReadDeadline(time.Now())
		c.closeErr = c.Conn.Close()
		if c.readMu.TryLock() {
			c.releaseReaderLocked()
			c.readMu.Unlock()
		}
	})
	return c.closeErr
}

func (c *verifiedConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer func() {
		if c.readClosed.Load() {
			c.releaseReaderLocked()
		}
		c.readMu.Unlock()
		if c.readClosed.Load() {
			c.readMu.Lock()
			c.releaseReaderLocked()
			c.readMu.Unlock()
		}
	}()
	if c.readClosed.Load() {
		return 0, net.ErrClosed
	}
	if len(c.pending) > 0 {
		return c.readPending(p), nil
	}
	for {
		frame, err := c.readRecord()
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				return 0, err
			}
			c.releaseReadBufferLocked()
			c.readOffset = 0
			c.readTarget = 0
			c.sendAlert()
			return 0, err
		}
		switch frame[0] {
		case alert:
			c.releaseReadBufferLocked()
			return 0, fmt.Errorf("shadow-tls: remote alert: %w", net.ErrClosed)
		case applicationData:
			if c.hmacIgnore != nil {
				if verifyApplicationDataInto(frame, c.hmacIgnore, false, &c.readSum) {
					c.releaseReadBufferLocked()
					continue
				}
				c.hmacIgnore = nil
			}
			if !verifyApplicationDataInto(frame, c.hmacVerify, true, &c.readSum) {
				c.releaseReadBufferLocked()
				c.sendAlert()
				return 0, errors.New("shadow-tls: application data verification failed")
			}
			c.pending = frame[tlsHMACHeaderSize:]
			if len(c.pending) == 0 {
				c.releaseReadBufferLocked()
				continue
			}
			return c.readPending(p), nil
		default:
			c.releaseReadBufferLocked()
			c.sendAlert()
			return 0, fmt.Errorf("shadow-tls: unexpected TLS record type: %d", frame[0])
		}
	}
}

func (c *verifiedConn) readRecord() ([]byte, error) {
	// Borrow c.readBuffer from pool only after reading the 5-byte TLS record
	// header into the embedded readHdr array so each record takes a single
	// GetBuffer/PutBuffer round trip and idle conns pin zero pool memory.
	if c.reader == nil {
		c.reader = iout.NewAdaptiveReader(c.Conn)
	}
	if c.readOffset < tlsHeaderSize {
		n, err := io.ReadFull(c.reader, c.readHdr[c.readOffset:tlsHeaderSize])
		c.readOffset += n
		if err != nil {
			return nil, err
		}
		length := int(binary.BigEndian.Uint16(c.readHdr[3:]))
		c.readTarget = tlsHeaderSize + length
		if c.readBuffer != nil {
			pool.PutBuffer(c.readBuffer)
			c.readBuffer = nil
		}
		c.readBuffer = pool.GetBuffer(c.readTarget)
		copy(c.readBuffer[:tlsHeaderSize], c.readHdr[:])
	}
	if c.readOffset < c.readTarget {
		n, err := io.ReadFull(c.reader, c.readBuffer[c.readOffset:c.readTarget])
		c.readOffset += n
		if err != nil {
			return nil, err
		}
	}
	frame := c.readBuffer[:c.readTarget]
	c.readOffset = 0
	c.readTarget = 0
	return frame, nil
}

func (c *verifiedConn) readPending(p []byte) int {
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	if len(c.pending) == 0 && c.readBuffer != nil && c.readOffset == 0 {
		pool.PutBuffer(c.readBuffer)
		c.readBuffer = nil
		c.pending = nil
	}
	return n
}

func (c *verifiedConn) sendAlert() {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	sendAlert(c.Conn)
}

func (c *verifiedConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeBroken {
		return 0, c.writeErr
	}
	total := len(p)
	for len(p) > 0 {
		length := len(p)
		if length > maxTLSPlaintext {
			length = maxTLSPlaintext
		}
		if err := c.writeRecord(p[:length]); err != nil {
			c.writeBroken = true
			c.writeErr = err
			return total - len(p), err
		}
		p = p[length:]
	}
	return total, nil
}

func (c *verifiedConn) writeRecord(p []byte) error {
	header := &c.writeHdr
	header[0] = applicationData
	header[1] = 3
	header[2] = 3
	binary.BigEndian.PutUint16(header[3:tlsHeaderSize], uint16(hmacSize+len(p)))
	_, _ = c.hmacAdd.Write(p)
	hmacHash := c.hmacAdd.Sum(c.writeSum[:0])[:hmacSize]
	_, _ = c.hmacAdd.Write(hmacHash)
	copy(header[tlsHeaderSize:], hmacHash)
	c.writeVec[0] = header[:]
	c.writeVec[1] = p
	bufs := net.Buffers(c.writeVec[:])
	_, err := bufs.WriteTo(c.Conn)
	c.writeVec = [2][]byte{}
	return err
}

func (c *verifiedConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return netproxy.ForwardCloseWrite(c.Conn)
}

func (c *verifiedConn) Upstream() any { return c.Conn }

func verifyApplicationData(frame []byte, h hash.Hash, update bool) bool {
	var sum [sha1.Size]byte
	return verifyApplicationDataInto(frame, h, update, &sum)
}

func verifyApplicationDataInto(frame []byte, h hash.Hash, update bool, sumBuf *[sha1.Size]byte) bool {
	if len(frame) < tlsHMACHeaderSize || frame[0] != applicationData || frame[1] != 3 || frame[2] != 3 {
		return false
	}
	_, _ = h.Write(frame[tlsHMACHeaderSize:])
	hmacHash := h.Sum(sumBuf[:0])[:hmacSize]
	if update {
		_, _ = h.Write(hmacHash)
	}
	return hmac.Equal(frame[tlsHeaderSize:tlsHMACHeaderSize], hmacHash)
}

func verifyClientHello(frame []byte, users []User) (*User, error) {
	const minLength = tlsHeaderSize + 1 + 3 + 2 + tlsRandomSize + 1 + tlsSessionIDSize
	const hmacIndex = sessionIDLengthIndex + 1 + tlsSessionIDSize - hmacSize
	if len(frame) < minLength {
		return nil, io.ErrUnexpectedEOF
	}
	if frame[0] != handshake || frame[tlsHeaderSize] != clientHello {
		return nil, errors.New("shadow-tls: unexpected ClientHello record")
	}
	if frame[sessionIDLengthIndex] != tlsSessionIDSize {
		return nil, errors.New("shadow-tls: unexpected session ID length")
	}
	for i := range users {
		user := &users[i]
		h := hmac.New(sha1.New, []byte(user.Password))
		_, _ = h.Write(frame[tlsHeaderSize:hmacIndex])
		_, _ = h.Write([]byte{0, 0, 0, 0})
		_, _ = h.Write(frame[hmacIndex+hmacSize:])
		var sum [sha1.Size]byte
		if hmac.Equal(frame[hmacIndex:hmacIndex+hmacSize], h.Sum(sum[:0])[:hmacSize]) {
			return user, nil
		}
	}
	return nil, errors.New("shadow-tls: ClientHello HMAC mismatch")
}

func copyByFrameUntilHMACMatches(conn, handshakeConn net.Conn, hmacVerify hash.Hash, hmacReset func()) ([]byte, error) {
	for {
		frame, err := readFrame(conn)
		if err != nil {
			return nil, fmt.Errorf("shadow-tls: read client record: %w", err)
		}
		if len(frame) > tlsHMACHeaderSize && frame[0] == applicationData {
			hmacReset()
			_, _ = hmacVerify.Write(frame[tlsHMACHeaderSize:])
			var sum [sha1.Size]byte
			hmacHash := hmacVerify.Sum(sum[:0])[:hmacSize]
			if hmac.Equal(hmacHash, frame[tlsHeaderSize:tlsHMACHeaderSize]) {
				hmacReset()
				_, _ = hmacVerify.Write(frame[tlsHMACHeaderSize:])
				_, _ = hmacVerify.Write(frame[tlsHeaderSize:tlsHMACHeaderSize])
				return append([]byte(nil), frame[tlsHMACHeaderSize:]...), nil
			}
		}
		if _, err = handshakeConn.Write(frame); err != nil {
			return nil, fmt.Errorf("shadow-tls: write client record: %w", err)
		}
	}
}

func copyByFrameWithModification(conn, handshakeConn net.Conn, password string, serverRandom []byte, hmacWrite hash.Hash) error {
	writeKey := kdf(password, serverRandom)
	for {
		frame, err := readFrame(conn)
		if err != nil {
			return fmt.Errorf("shadow-tls: read server record: %w", err)
		}
		if frame[0] != applicationData {
			if _, err = handshakeConn.Write(frame); err != nil {
				return fmt.Errorf("shadow-tls: write server record: %w", err)
			}
			continue
		}
		xorSlice(frame[tlsHeaderSize:], writeKey)
		_, _ = hmacWrite.Write(frame[tlsHeaderSize:])
		binary.BigEndian.PutUint16(frame[3:5], uint16(len(frame)-tlsHeaderSize+hmacSize))
		var sum [sha1.Size]byte
		hmacHash := hmacWrite.Sum(sum[:0])[:hmacSize]
		if err = writeBuffers(handshakeConn, frame[:tlsHeaderSize], hmacHash, frame[tlsHeaderSize:]); err != nil {
			return fmt.Errorf("shadow-tls: write modified server record: %w", err)
		}
	}
}

func kdf(password string, serverRandom []byte) []byte {
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(password))
	_, _ = hasher.Write(serverRandom)
	return hasher.Sum(nil)
}

func xorSlice(data, key []byte) {
	if len(key) == sha256.Size {
		k0 := binary.LittleEndian.Uint64(key[0:])
		k1 := binary.LittleEndian.Uint64(key[8:])
		k2 := binary.LittleEndian.Uint64(key[16:])
		k3 := binary.LittleEndian.Uint64(key[24:])
		i := 0
		for ; i+32 <= len(data); i += 32 {
			binary.LittleEndian.PutUint64(data[i:], binary.LittleEndian.Uint64(data[i:])^k0)
			binary.LittleEndian.PutUint64(data[i+8:], binary.LittleEndian.Uint64(data[i+8:])^k1)
			binary.LittleEndian.PutUint64(data[i+16:], binary.LittleEndian.Uint64(data[i+16:])^k2)
			binary.LittleEndian.PutUint64(data[i+24:], binary.LittleEndian.Uint64(data[i+24:])^k3)
		}
		for ; i < len(data); i++ {
			data[i] ^= key[i&31]
		}
		return
	}
	for i := range data {
		data[i] ^= key[i%len(key)]
	}
}

func sendAlert(writer io.Writer) {
	const recordSize = 31
	record := [recordSize]byte{alert, 3, 3, 0, recordSize - tlsHeaderSize}
	if _, err := rand.Read(record[tlsHeaderSize:]); err == nil {
		_, _ = writer.Write(record[:])
	}
}

func hmacReset(h hash.Hash, serverRandom []byte, side byte) {
	h.Reset()
	_, _ = h.Write(serverRandom)
	_, _ = h.Write([]byte{side})
}
