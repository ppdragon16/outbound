package obfs

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/netproxy"
)

type Conn struct {
	net.Conn
	Obfs                IObfs
	underPostdecryptBuf *bytes.Buffer
	readLater           io.Reader

	init        bool
	initMu      sync.Mutex
	writeBroken bool
	addrLen     int
	cipher      *ciphers.StreamCipher

	readMu  sync.Mutex
	writeMu sync.Mutex
}

func NewConn(c net.Conn, obfs IObfs) (*Conn, error) {
	return &Conn{
		Conn:                c,
		Obfs:                obfs,
		underPostdecryptBuf: new(bytes.Buffer),
		addrLen:             30,
	}, nil
}

func (c *Conn) Close() error {
	return c.Conn.Close()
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
	defer c.readMu.Unlock()
	if err := c.ensureInit(); err != nil {
		return 0, err
	}
	// Conn Read: obfs->ss->proto
	if c.readLater != nil {
		n, _ = c.readLater.Read(b)
		if n != 0 {
			return n, nil
		}
		c.readLater = nil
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
				c.readLater = bytes.NewReader(append([]byte(nil), decodedData...))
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
		c.readLater = bytes.NewReader(append([]byte(nil), decodedData[n:]...))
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
	if cw, ok := c.Conn.(netproxy.CloseWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}
