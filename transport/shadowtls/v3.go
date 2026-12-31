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

func generateSessionID(password string, clientHello, sessionID []byte) error {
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

func (c *streamWrapper) Authorized() (isTLS13 bool, authorized bool, serverRandom []byte, readHMAC hash.Hash) {
	return c.isTLS13, c.authorized, c.serverRandom, c.readHMAC
}

func (c *streamWrapper) Read(p []byte) (int, error) {
	if c.detached {
		return 0, io.EOF
	}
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
	closeErr    error
	readClosed  atomic.Bool
	reader      *iout.AdaptiveReader
	hmacAdd     hash.Hash
	hmacVerify  hash.Hash
	hmacIgnore  hash.Hash
	pending     []byte
	readBuffer  []byte
	readHdr     [tlsHMACHeaderSize]byte
	readSum     [sha1.Size]byte
	readTarget  int
	readOffset  int
	writeHdr    [tlsHMACHeaderSize]byte
	writeSum    [sha1.Size]byte
	writeVec    [2][]byte
	writeBufs   net.Buffers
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
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.pending) > 0 {
		return c.readPending(p), nil
	}
	if c.readOffset == 0 && c.hmacIgnore == nil {
		if c.reader == nil {
			c.reader = iout.NewAdaptiveReader(c.Conn)
		}
		hn, err := io.ReadFull(c.reader, c.readHdr[:tlsHeaderSize])
		if err != nil {
			if c.readClosed.Load() {
				c.releaseReadBufferLocked()
				c.readOffset = 0
				c.readTarget = 0
				return 0, net.ErrClosed
			}
			c.readOffset = hn
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				return 0, err
			}
			c.releaseReadBufferLocked()
			c.readOffset = 0
			c.readTarget = 0
			if !errors.Is(err, io.EOF) {
				c.sendAlert()
			}
			return 0, err
		}
		c.readOffset = tlsHeaderSize
		length := int(binary.BigEndian.Uint16(c.readHdr[3:tlsHeaderSize]))
		payloadLen := length - hmacSize
		if c.readHdr[0] == applicationData && c.readHdr[1] == 3 && c.readHdr[2] == 3 && payloadLen > 0 && len(p) >= payloadLen {
			tn, terr := io.ReadFull(c.reader, c.readHdr[tlsHeaderSize:tlsHMACHeaderSize])
			if terr != nil {
				if c.readClosed.Load() {
					c.releaseReadBufferLocked()
					c.readOffset = 0
					c.readTarget = 0
					return 0, net.ErrClosed
				}
				var netErr net.Error
				if errors.As(terr, &netErr) && netErr.Timeout() {
					c.readTarget = tlsHeaderSize + length
					c.readBuffer = pool.GetBuffer(c.readTarget)
					copy(c.readBuffer[:tlsHeaderSize+tn], c.readHdr[:tlsHeaderSize+tn])
					c.readOffset = tlsHeaderSize + tn
					return 0, terr
				}
				if errors.Is(terr, io.EOF) {
					terr = io.ErrUnexpectedEOF
				}
				c.releaseReadBufferLocked()
				c.readOffset = 0
				c.readTarget = 0
				c.sendAlert()
				return 0, terr
			}
			pn, perr := io.ReadFull(c.reader, p[:payloadLen])
			if perr != nil {
				if c.readClosed.Load() {
					clear(p[:pn])
					c.releaseReadBufferLocked()
					c.readOffset = 0
					c.readTarget = 0
					return 0, net.ErrClosed
				}
				var netErr net.Error
				if errors.As(perr, &netErr) && netErr.Timeout() {
					c.readTarget = tlsHeaderSize + length
					c.readBuffer = pool.GetBuffer(c.readTarget)
					copy(c.readBuffer[:tlsHMACHeaderSize], c.readHdr[:tlsHMACHeaderSize])
					copy(c.readBuffer[tlsHMACHeaderSize:], p[:pn])
					clear(p[:pn])
					c.readOffset = tlsHMACHeaderSize + pn
					return 0, perr
				}
				if errors.Is(perr, io.EOF) {
					perr = io.ErrUnexpectedEOF
				}
				clear(p[:pn])
				c.releaseReadBufferLocked()
				c.readOffset = 0
				c.readTarget = 0
				c.sendAlert()
				return 0, perr
			}
			c.readOffset = 0
			c.readTarget = 0
			_, _ = c.hmacVerify.Write(p[:payloadLen])
			hmacHash := c.hmacVerify.Sum(c.readSum[:0])[:hmacSize]
			_, _ = c.hmacVerify.Write(hmacHash)
			if !hmac.Equal(c.readHdr[tlsHeaderSize:tlsHMACHeaderSize], hmacHash) {
				clear(p[:payloadLen])
				c.sendAlert()
				return 0, errors.New("shadow-tls: application data verification failed")
			}
			return payloadLen, nil
		}
		// Fall back to pooled readBuffer for non-appData, empty, or small caller slices.
		c.readTarget = tlsHeaderSize + length
		if c.readBuffer != nil {
			pool.PutBuffer(c.readBuffer)
			c.readBuffer = nil
		}
		c.readBuffer = pool.GetBuffer(c.readTarget)
		copy(c.readBuffer[:tlsHeaderSize], c.readHdr[:tlsHeaderSize])
	}
	for {
		frame, err := c.readRecord()
		if err != nil {
			if c.readClosed.Load() {
				c.releaseReadBufferLocked()
				c.readOffset = 0
				c.readTarget = 0
				return 0, net.ErrClosed
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				return 0, err
			}
			c.releaseReadBufferLocked()
			c.readOffset = 0
			c.readTarget = 0
			if !errors.Is(err, io.EOF) {
				c.sendAlert()
			}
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
		hadOffset := c.readOffset > 0
		n, err := io.ReadFull(c.reader, c.readHdr[c.readOffset:tlsHeaderSize])
		c.readOffset += n
		if err != nil {
			if errors.Is(err, io.EOF) && hadOffset {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		length := int(binary.BigEndian.Uint16(c.readHdr[3:]))
		c.readTarget = tlsHeaderSize + length
		if c.readBuffer != nil {
			pool.PutBuffer(c.readBuffer)
			c.readBuffer = nil
		}
		c.readBuffer = pool.GetBuffer(c.readTarget)
		copy(c.readBuffer[:tlsHeaderSize], c.readHdr[:tlsHeaderSize])
	}
	if c.readOffset < c.readTarget {
		n, err := io.ReadFull(c.reader, c.readBuffer[c.readOffset:c.readTarget])
		c.readOffset += n
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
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
	if c.writeBroken || c.readClosed.Load() {
		return
	}
	if err := sendAlert(c.Conn); err != nil {
		c.writeBroken = true
		c.writeErr = err
	}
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
	c.writeBufs = c.writeVec[:]
	_, err := c.writeBufs.WriteTo(c.Conn)
	c.writeVec = [2][]byte{}
	c.writeBufs = nil
	return err
}

func (c *verifiedConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return netproxy.ForwardCloseWrite(c.Conn)
}

func (c *verifiedConn) Upstream() any { return c.Conn }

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

func sendAlert(writer io.Writer) error {
	const recordSize = 31
	record := [recordSize]byte{alert, 3, 3, 0, recordSize - tlsHeaderSize}
	if _, err := rand.Read(record[tlsHeaderSize:]); err != nil {
		return err
	}
	n, err := writer.Write(record[:])
	if err != nil {
		return err
	}
	if n != len(record) {
		return io.ErrShortWrite
	}
	return nil
}

func hmacReset(h hash.Hash, serverRandom []byte, side byte) {
	h.Reset()
	_, _ = h.Write(serverRandom)
	_, _ = h.Write([]byte{side})
}
