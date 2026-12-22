package simpleobfs

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"
)

type captureWriteConn struct {
	net.Conn
	buf bytes.Buffer
}

func (c *captureWriteConn) Write(b []byte) (int, error)       { return c.buf.Write(b) }
func (c *captureWriteConn) Read(b []byte) (int, error)        { return 0, nil }
func (c *captureWriteConn) Close() error                      { return nil }
func (c *captureWriteConn) LocalAddr() net.Addr               { return nil }
func (c *captureWriteConn) RemoteAddr() net.Addr              { return nil }
func (c *captureWriteConn) SetDeadline(time.Time) error       { return nil }
func (c *captureWriteConn) SetReadDeadline(time.Time) error   { return nil }
func (c *captureWriteConn) SetWriteDeadline(time.Time) error  { return nil }

func TestHTTPObfsIPv6HostBrackets(t *testing.T) {
	capConn := &captureWriteConn{}
	obfs := NewHTTPObfs(capConn, "2001:db8::1", "443", "/")
	if _, err := obfs.Write([]byte("payload")); err != nil {
		t.Fatalf("Write with IPv6 host failed: %v", err)
	}
	out := capConn.buf.String()
	if !strings.Contains(out, "Host: [2001:db8::1]:443\r\n") {
		t.Fatalf("missing bracketed IPv6 Host header in:\n%s", out)
	}
}
