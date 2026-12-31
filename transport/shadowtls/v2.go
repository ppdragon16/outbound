package shadowtls

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
)

// hashReadConn feeds every TLS record received during a ShadowTLS v2 handshake
// into an HMAC-SHA1 without buffering past the handshake boundary.
type hashReadConn struct {
	net.Conn
	hmac     hash.Hash
	pending  []byte
	detached bool
}

func newHashReadConn(conn net.Conn, password string) *hashReadConn {
	return &hashReadConn{
		Conn: conn,
		hmac: hmac.New(sha1.New, []byte(password)),
	}
}

// detach disconnects hashReadConn from the underlying conn so uconn.Close()
// can recycle utls pooled buffers without sending close_notify or closing conn.
func (c *hashReadConn) detach() {
	c.detached = true
}

func (c *hashReadConn) Write(b []byte) (int, error) {
	if c.detached {
		return len(b), nil
	}
	return c.Conn.Write(b)
}

func (c *hashReadConn) Close() error {
	if c.detached {
		return nil
	}
	return c.Conn.Close()
}

func (c *hashReadConn) SetDeadline(t time.Time) error {
	if c.detached {
		return nil
	}
	return c.Conn.SetDeadline(t)
}

func (c *hashReadConn) SetReadDeadline(t time.Time) error {
	if c.detached {
		return nil
	}
	return c.Conn.SetReadDeadline(t)
}

func (c *hashReadConn) SetWriteDeadline(t time.Time) error {
	if c.detached {
		return nil
	}
	return c.Conn.SetWriteDeadline(t)
}

func (c *hashReadConn) Read(p []byte) (int, error) {
	if c.detached {
		return 0, io.EOF
	}
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	frame, err := readFrame(c.Conn)
	if err != nil {
		return 0, err
	}
	_, _ = c.hmac.Write(frame)
	n := copy(p, frame)
	c.pending = frame[n:]
	return n, nil
}

func (c *hashReadConn) sum8() [v2HMACSize]byte {
	var sum [sha1.Size]byte
	var out [v2HMACSize]byte
	copy(out[:], c.hmac.Sum(sum[:0])[:v2HMACSize])
	return out
}

// v2ClientConn wraps a post-handshake ShadowTLS v2 stream in TLS ApplicationData
// records, prefixing the very first client write with the 8-byte handshake HMAC.
type v2ClientConn struct {
	net.Conn
	readMu           sync.Mutex
	readClosed       atomic.Bool
	readRemaining    int
	readHeader       [tlsHeaderSize]byte
	readHeaderOffset int

	writeMu       sync.Mutex
	writeBroken   bool
	writeErr      error
	closeOnce     sync.Once
	closeErr      error
	hmacSent      bool
	handshakeHMAC [v2HMACSize]byte
	writeHdr      [tlsHeaderSize]byte
	writeVec      [3][]byte
	writeBufs     net.Buffers
}

func newV2ClientConn(conn net.Conn, handshakeHMAC [v2HMACSize]byte) *v2ClientConn {
	return &v2ClientConn{
		Conn:          conn,
		handshakeHMAC: handshakeHMAC,
	}
}

func (c *v2ClientConn) Close() error {
	c.closeOnce.Do(func() {
		c.readClosed.Store(true)
		_ = c.Conn.SetReadDeadline(time.Now())
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}

func (c *v2ClientConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.readClosed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if c.readRemaining > 0 {
			if len(p) > c.readRemaining {
				p = p[:c.readRemaining]
			}
			n, err := c.Conn.Read(p)
			c.readRemaining -= n
			if err != nil {
				if c.readClosed.Load() {
					c.readRemaining = 0
					return n, net.ErrClosed
				}
				if errors.Is(err, io.EOF) && c.readRemaining > 0 {
					c.readRemaining = 0
					return n, io.ErrUnexpectedEOF
				}
				var netErr net.Error
				if !errors.As(err, &netErr) || !netErr.Timeout() {
					c.readRemaining = 0
				}
			}
			return n, err
		}
		hadHeader := c.readHeaderOffset > 0
		n, err := io.ReadFull(c.Conn, c.readHeader[c.readHeaderOffset:])
		c.readHeaderOffset += n
		if err != nil {
			if c.readClosed.Load() {
				c.readHeaderOffset = 0
				return 0, net.ErrClosed
			}
			if errors.Is(err, io.EOF) && hadHeader {
				c.readHeaderOffset = 0
				return 0, io.ErrUnexpectedEOF
			}
			var netErr net.Error
			if !errors.As(err, &netErr) || !netErr.Timeout() {
				c.readHeaderOffset = 0
			}
			return 0, err
		}
		c.readHeaderOffset = 0
		switch c.readHeader[0] {
		case alert:
			return 0, fmt.Errorf("shadow-tls: remote alert: %w", net.ErrClosed)
		case applicationData:
		default:
			return 0, fmt.Errorf("shadow-tls: unexpected TLS record type: %d", c.readHeader[0])
		}
		length := int(binary.BigEndian.Uint16(c.readHeader[3:]))
		if length == 0 {
			continue
		}
		c.readRemaining = length
	}
}

func (c *v2ClientConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeBroken {
		return 0, c.writeErr
	}
	total := len(p)
	if !c.hmacSent {
		firstLen := min(len(p), maxTLSPlaintext-v2HMACSize)
		c.writeHdr[0] = applicationData
		c.writeHdr[1] = 3
		c.writeHdr[2] = 3
		binary.BigEndian.PutUint16(c.writeHdr[3:tlsHeaderSize], uint16(v2HMACSize+firstLen))
		c.writeVec[0] = c.writeHdr[:]
		c.writeVec[1] = c.handshakeHMAC[:]
		if firstLen > 0 {
			c.writeVec[2] = p[:firstLen]
			c.writeBufs = c.writeVec[:3]
		} else {
			c.writeBufs = c.writeVec[:2]
		}
		_, err := c.writeBufs.WriteTo(c.Conn)
		c.writeVec = [3][]byte{}
		c.writeBufs = nil
		if err != nil {
			c.writeBroken = true
			c.writeErr = err
			return 0, err
		}
		c.hmacSent = true
		p = p[firstLen:]
		if len(p) == 0 {
			return total, nil
		}
	}
	for len(p) > 0 {
		chunk := min(len(p), maxTLSPlaintext)
		c.writeHdr[0] = applicationData
		c.writeHdr[1] = 3
		c.writeHdr[2] = 3
		binary.BigEndian.PutUint16(c.writeHdr[3:tlsHeaderSize], uint16(chunk))
		c.writeVec[0] = c.writeHdr[:]
		c.writeVec[1] = p[:chunk]
		c.writeBufs = c.writeVec[:2]
		_, err := c.writeBufs.WriteTo(c.Conn)
		c.writeVec = [3][]byte{}
		c.writeBufs = nil
		if err != nil {
			c.writeBroken = true
			c.writeErr = err
			return total - len(p), err
		}
		p = p[chunk:]
	}
	return total, nil
}

func (c *v2ClientConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return netproxy.ForwardCloseWrite(c.Conn)
}

func (c *v2ClientConn) Upstream() any { return c.Conn }
