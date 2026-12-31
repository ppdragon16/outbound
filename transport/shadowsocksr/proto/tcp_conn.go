package proto

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/shadowsocks_stream"
)

type Conn struct {
	net.Conn
	Protocol            IProtocol
	isOrigin            bool
	underPostdecryptBuf pool.PooledBuffer
	leftBuf             []byte
	leftOff             int

	writeBroken bool
	closed      atomic.Bool
	writeMu     sync.Mutex
	readMu      sync.Mutex
}

func NewConn(c net.Conn, proto IProtocol) (*Conn, error) {
	switch c.(type) {
	case *shadowsocks_stream.TcpConn:
	default:
		return nil, fmt.Errorf("unsupported inner Conn")
	}
	_, isOrigin := proto.(*origin)
	return &Conn{
		Conn:     c,
		Protocol: proto,
		isOrigin: isOrigin,
	}, nil
}

func (c *Conn) releaseLeftBufLocked() {
	c.underPostdecryptBuf.Reset()
	if c.leftBuf != nil {
		pool.PutBuffer(c.leftBuf)
		c.leftBuf = nil
		c.leftOff = 0
	}
}

func (c *Conn) Close() error {
	c.closed.Store(true)
	_ = c.Conn.SetReadDeadline(time.Now())
	err := c.Conn.Close()
	if c.readMu.TryLock() {
		c.releaseLeftBufLocked()
		c.readMu.Unlock()
	}
	return err
}

func (c *Conn) Read(b []byte) (n int, err error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer func() {
		if c.closed.Load() {
			c.releaseLeftBufLocked()
		}
		c.readMu.Unlock()
		if c.closed.Load() {
			c.readMu.Lock()
			c.releaseLeftBufLocked()
			c.readMu.Unlock()
		}
	}()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	// Conn Read: obfs->ss->proto
	if c.leftBuf != nil {
		n = copy(b, c.leftBuf[c.leftOff:])
		c.leftOff += n
		if c.leftOff >= len(c.leftBuf) {
			pool.PutBuffer(c.leftBuf)
			c.leftBuf = nil
			c.leftOff = 0
		}
		return n, nil
	}
	if c.isOrigin {
		return c.Conn.Read(b)
	}
	readChunk := min(max(len(b), 4096), 16384)
	buf := pool.GetBuffer(readChunk)
	defer pool.PutBuffer(buf)
readAgain:
	n, err = c.Conn.Read(buf)
	if n == 0 && err != nil {
		return 0, err
	}
	if n == 0 && err == nil {
		goto readAgain
	}
	readErr := err

	// append buf to c.underPostdecryptBuf
	c.underPostdecryptBuf.Write(buf[:n])
	postDecryptedData, length, err := c.Protocol.Decode(c.underPostdecryptBuf.Bytes())
	if err != nil {
		c.underPostdecryptBuf.Reset()
		return 0, err
	}
	if length == 0 {
		if readErr != nil {
			return 0, readErr
		}
		// Not enough to postDecrypt yet. Keep reading so callers never see
		// (0, nil), which many treat as EOF; the next iteration appends
		// fresh wire bytes to the accumulator before re-decoding.
		goto readAgain
	} else {
		c.underPostdecryptBuf.Next(length)
	}
	if len(postDecryptedData) == 0 {
		// A consumed frame carried no payload; keep reading rather than
		// reporting a zero-byte success.
		goto readAgain
	}

	n = copy(b, postDecryptedData)
	if n < len(postDecryptedData) {
		rem := len(postDecryptedData) - n
		c.leftBuf = pool.GetBuffer(rem)
		copy(c.leftBuf, postDecryptedData[n:])
		c.leftOff = 0
	}
	return n, nil
}

func (c *Conn) Write(b []byte) (n int, err error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeBroken {
		return 0, net.ErrClosed
	}
	if c.isOrigin {
		if _, err = iout.WriteFull(c.Conn, b); err != nil {
			c.writeBroken = true
			return 0, err
		}
		return len(b), nil
	}
	// Conn Write: obfs<-ss<-proto
	data, err := c.Protocol.Encode(b)
	if err != nil {
		c.writeBroken = true
		return 0, err
	}
	if _, err = iout.WriteFull(c.Conn, data); err != nil {
		c.writeBroken = true
		return 0, err
	}
	return len(b), nil
}

// CloseWrite forwards the half-close to the inner conn so a relay FIN
// propagates through the protocol layer as a transport FIN.
func (c *Conn) CloseWrite() error {
	return netproxy.ForwardCloseWrite(c.Conn)
}
