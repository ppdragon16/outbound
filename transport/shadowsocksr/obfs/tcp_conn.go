package obfs

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
)

type Conn struct {
	net.Conn
	Obfs    IObfs
	leftBuf []byte
	leftOff int

	init        bool
	initMu      sync.Mutex
	writeBroken bool
	closed      atomic.Bool
	addrLen     int
	cipher      *ciphers.StreamCipher

	readMu  sync.Mutex
	writeMu sync.Mutex
}

func (c *Conn) releaseLeftBufLocked() {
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

func NewConn(c net.Conn, obfs IObfs) (*Conn, error) {
	return &Conn{
		Conn:    c,
		Obfs:    obfs,
		addrLen: 30,
	}, nil
}

func (c *Conn) initEncoder() (err error) {
	if c.cipher == nil {
		return fmt.Errorf("outer conn did not init cipher of Obfs")
	}
	ivLen := c.cipher.InfoIVLen()
	key := c.cipher.Key()
	if key == nil {
		return fmt.Errorf("outer conn did not init cipher")
	}

	info := c.Obfs.GetServerInfo()
	info.IVLen = ivLen
	info.Key = key
	// Dial: obfs->ss->proto
	// Conn Write: obfs<-ss<-proto
	info.AddrLen = c.addrLen
	c.Obfs.SetServerInfo(info)

	return nil
}

func (c *Conn) SetCipher(cipher *ciphers.StreamCipher) {
	c.initMu.Lock()
	c.cipher = cipher
	c.initMu.Unlock()
}

func (c *Conn) SetAddrLen(addrLen int) {
	c.initMu.Lock()
	c.addrLen = addrLen
	c.initMu.Unlock()
}

func (c *Conn) ensureInit() error {
	c.initMu.Lock()
	defer c.initMu.Unlock()
	if c.init {
		return nil
	}
	if err := c.initEncoder(); err != nil {
		return err
	}
	c.init = true
	return nil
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
	if err := c.ensureInit(); err != nil {
		return 0, err
	}
	// Conn Read: obfs->ss->proto
	if c.leftBuf != nil {
		n = copy(b, c.leftBuf[c.leftOff:])
		c.leftOff += n
		if c.leftOff >= len(c.leftBuf) {
			c.releaseLeftBufLocked()
		}
		return n, nil
	}
readAgain:
	n, err = c.Conn.Read(b)
	if n == 0 && err != nil {
		return 0, err
	}
	readErr := err
	decodedData, needSendBack, err := c.Obfs.Decode(b[:n])
	if err != nil {
		return 0, err
	}
	if needSendBack {
		if werr := c.writeSendBack(); werr != nil {
			if len(decodedData) > 0 {
				c.leftBuf = pool.GetBuffer(len(decodedData))
				copy(c.leftBuf, decodedData)
				c.leftOff = 0
			}
			return 0, werr
		}
		if len(decodedData) == 0 {
			if readErr != nil {
				return 0, readErr
			}
			goto readAgain
		}
	}
	if len(decodedData) == 0 && readErr != nil {
		return 0, readErr
	}
	if len(decodedData) == 0 {
		goto readAgain
		//return 0, nil
	}
	if &b[0] == &decodedData[0] {
		return len(decodedData), nil
	}
	// len(decodedData) may > input len(b[:n])
	n = copy(b, decodedData)
	if n < len(decodedData) {
		rem := len(decodedData) - n
		c.leftBuf = pool.GetBuffer(rem)
		copy(c.leftBuf, decodedData[n:])
		c.leftOff = 0
	}
	return n, nil
}

func (c *Conn) encode(b []byte) (outData []byte, err error) {
	if err = c.ensureInit(); err != nil {
		return nil, err
	}
	return c.Obfs.Encode(b)
}

func (c *Conn) writeEncoded(b []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeBroken {
		return net.ErrClosed
	}
	// Conn Write: obfs<-ss<-proto
	data, err := c.encode(b)
	if err != nil {
		c.writeBroken = true
		return err
	}
	if _, err = iout.WriteFull(c.Conn, data); err != nil {
		c.writeBroken = true
		return err
	}
	return nil
}

func (c *Conn) writeSendBack() error {
	return c.writeEncoded(nil)
}

func (c *Conn) Write(b []byte) (n int, err error) {
	if len(b) == 0 {
		c.writeMu.Lock()
		broken := c.writeBroken
		c.writeMu.Unlock()
		if broken {
			return 0, net.ErrClosed
		}
		return 0, nil
	}
	if err := c.writeEncoded(b); err != nil {
		return 0, err
	}
	return len(b), nil
}

// CloseWrite forwards the half-close to the inner conn so a relay FIN
// propagates through the obfs layer as a transport FIN.
func (c *Conn) CloseWrite() error {
	return netproxy.ForwardCloseWrite(c.Conn)
}
