package encryption

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"io"
	"net"
	"sync"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"lukechampine.com/blake3"
)

func NewCTR(key, iv []byte) cipher.Stream {
	k := pool.GetBuffer(32)
	defer func() {
		clear(k)
		pool.PutBuffer(k)
	}()
	blake3.DeriveKey(k, "VLESS", key) // avoids using key directly
	block, _ := aes.NewCipher(k)
	return cipher.NewCTR(block, iv)
	//chacha20.NewUnauthenticatedCipher()
}

type XorConn struct {
	net.Conn
	CTR          cipher.Stream
	PeerCTR      cipher.Stream
	OutSkip      int
	OutHeader    []byte
	InSkip       int
	InHeader     []byte
	outHeaderBuf [5]byte
	inHeaderBuf  [5]byte
	writeMu      sync.Mutex
	writeBroken  bool
	writeErr     error
}

func NewXorConn(conn net.Conn, ctr, peerCTR cipher.Stream, outSkip, inSkip int) *XorConn {
	c := &XorConn{
		Conn:    conn,
		CTR:     ctr,
		PeerCTR: peerCTR,
		OutSkip: outSkip,
		InSkip:  inSkip,
	}
	c.OutHeader = c.outHeaderBuf[:0]
	c.InHeader = c.inHeaderBuf[:0]
	return c
}

func (c *XorConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeBroken {
		return 0, c.writeErr
	}
	for p := b; ; {
		if len(p) <= c.OutSkip {
			c.OutSkip -= len(p)
			break
		}
		p = p[c.OutSkip:]
		c.OutSkip = 0
		need := 5 - len(c.OutHeader)
		if len(p) < need {
			c.OutHeader = append(c.OutHeader, p...)
			c.CTR.XORKeyStream(p, p)
			break
		}
		c.OutSkip, _ = DecodeHeader(append(c.OutHeader, p[:need]...))
		c.OutHeader = c.OutHeader[:0]
		c.CTR.XORKeyStream(p[:need], p[:need])
		p = p[need:]
	}
	if _, err := iout.WriteFull(c.Conn, b); err != nil {
		c.writeBroken = true
		c.writeErr = err
		return 0, err
	}
	return len(b), nil
}

func (c *XorConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	n, err := c.Conn.Read(b)
	for p := b[:n]; ; {
		if len(p) <= c.InSkip {
			c.InSkip -= len(p)
			break
		}
		p = p[c.InSkip:]
		c.InSkip = 0
		if c.PeerCTR == nil {
			return n - len(p), errors.New("vless encryption: missing peer CTR cipher")
		}
		need := 5 - len(c.InHeader)
		if len(p) < need {
			c.PeerCTR.XORKeyStream(p, p)
			c.InHeader = append(c.InHeader, p...)
			break
		}
		c.PeerCTR.XORKeyStream(p[:need], p[:need])
		c.InSkip, _ = DecodeHeader(append(c.InHeader, p[:need]...))
		c.InHeader = c.InHeader[:0]
		p = p[need:]
	}
	return n, err
}

func (c *XorConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return netproxy.ForwardCloseWrite(c.Conn)
}

var _ io.ReadWriter = (*XorConn)(nil)
