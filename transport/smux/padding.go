package smux

import (
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"sync"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
)

const (
	kFirstPaddings   = 16
	maxPaddingChunk  = 65535
	minPaddingBytes  = 256
	paddingRangeSpan = 512
)

// paddingConn implements sing-mux Version1 padding over the first 16 records
// in each direction, matching sagernet/sing-mux/padding.go on the wire.
type paddingConn struct {
	net.Conn

	readMu           sync.Mutex
	readPadding      int
	readRemaining    int
	paddingRemaining int
	readHdr          [4]byte
	readHdrOff       int
	drainBuf         [512]byte

	writeMu      sync.Mutex
	writePadding int
	writeBroken  bool
	writeErr     error
}

func newPaddingConn(conn net.Conn) net.Conn {
	return &paddingConn{Conn: conn}
}

func (c *paddingConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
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
			return n, err
		}
		if c.paddingRemaining > 0 {
			toRead := min(len(c.drainBuf), c.paddingRemaining)
			n, err := c.Conn.Read(c.drainBuf[:toRead])
			c.paddingRemaining -= n
			if err != nil {
				return 0, err
			}
			continue
		}
		if c.readPadding < kFirstPaddings {
			n, err := io.ReadFull(c.Conn, c.readHdr[c.readHdrOff:])
			c.readHdrOff += n
			if err != nil {
				var netErr net.Error
				if !errors.As(err, &netErr) || !netErr.Timeout() {
					c.readHdrOff = 0
				}
				return 0, err
			}
			c.readHdrOff = 0
			c.readRemaining = int(binary.BigEndian.Uint16(c.readHdr[0:2]))
			c.paddingRemaining = int(binary.BigEndian.Uint16(c.readHdr[2:4]))
			c.readPadding++
			continue
		}
		return c.Conn.Read(p)
	}
}

func (c *paddingConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeBroken {
		return 0, c.writeErr
	}
	total := len(p)
	if total == 0 {
		return 0, nil
	}
	if c.writePadding >= kFirstPaddings {
		return c.Conn.Write(p)
	}
	written := 0
	for len(p) > 0 {
		if c.writePadding >= kFirstPaddings {
			n, err := c.Conn.Write(p)
			written += n
			if err != nil {
				c.writeBroken = true
				c.writeErr = err
				return written, err
			}
			return written, nil
		}
		chunk := min(len(p), maxPaddingChunk)
		padLen := minPaddingBytes + rand.IntN(paddingRangeSpan)
		buf := pool.GetBuffer(4 + chunk + padLen)
		binary.BigEndian.PutUint16(buf[0:2], uint16(chunk))
		binary.BigEndian.PutUint16(buf[2:4], uint16(padLen))
		copy(buf[4:4+chunk], p[:chunk])
		clear(buf[4+chunk:])
		_, err := iout.WriteFull(c.Conn, buf)
		pool.PutBuffer(buf)
		if err != nil {
			c.writeBroken = true
			c.writeErr = err
			return written, err
		}
		c.writePadding++
		written += chunk
		p = p[chunk:]
	}
	return written, nil
}

func (c *paddingConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return netproxy.ForwardCloseWrite(c.Conn)
}

func (c *paddingConn) Upstream() any { return c.Conn }
