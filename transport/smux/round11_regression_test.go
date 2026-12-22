package smux

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"
)

type failFirstWriteConn struct {
	net.Conn
	failedOnce bool
	buf        bytes.Buffer
}

func (c *failFirstWriteConn) Write(p []byte) (int, error) {
	if !c.failedOnce {
		c.failedOnce = true
		return 0, errors.New("temporary write error")
	}
	return c.buf.Write(p)
}
func (c *failFirstWriteConn) Read([]byte) (int, error)         { return 0, nil }
func (c *failFirstWriteConn) Close() error                     { return nil }
func (c *failFirstWriteConn) LocalAddr() net.Addr              { return nil }
func (c *failFirstWriteConn) RemoteAddr() net.Addr             { return nil }
func (c *failFirstWriteConn) SetDeadline(time.Time) error      { return nil }
func (c *failFirstWriteConn) SetReadDeadline(time.Time) error  { return nil }
func (c *failFirstWriteConn) SetWriteDeadline(time.Time) error { return nil }

func TestSmuxConnFailedFirstWriteReturnsZeroAndRetries(t *testing.T) {
	raw := &failFirstWriteConn{}
	c := &Conn{
		Conn: raw,
		addr: "1.1.1.1:80",
	}
	n, err := c.Write([]byte("hello"))
	if err == nil || n != 0 {
		t.Fatalf("first Write = (%d, %v), want (0, error)", n, err)
	}
	if c.onceWrite {
		t.Fatal("onceWrite must stay false when initial write failed with 0 bytes written")
	}
	n, err = c.Write([]byte("hello"))
	if err != nil || n != 5 {
		t.Fatalf("retry Write = (%d, %v), want (5, nil)", n, err)
	}
	if !bytes.HasSuffix(raw.buf.Bytes(), []byte("hello")) {
		t.Fatalf("retry buffer %x missing payload suffix", raw.buf.Bytes())
	}
}
