package simpleobfs

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type stepRead struct {
	data []byte
	err  error
}

type r11ScriptedConn struct {
	steps []stepRead
}

func (c *r11ScriptedConn) Read(p []byte) (int, error) {
	if len(c.steps) == 0 {
		return 0, io.EOF
	}
	st := c.steps[0]
	c.steps = c.steps[1:]
	n := copy(p, st.data)
	return n, st.err
}
func (c *r11ScriptedConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *r11ScriptedConn) Close() error                     { return nil }
func (c *r11ScriptedConn) LocalAddr() net.Addr              { return nil }
func (c *r11ScriptedConn) RemoteAddr() net.Addr             { return nil }
func (c *r11ScriptedConn) SetDeadline(time.Time) error      { return nil }
func (c *r11ScriptedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *r11ScriptedConn) SetWriteDeadline(time.Time) error { return nil }

type r11TimeoutErr struct{}

func (r11TimeoutErr) Error() string   { return "i/o timeout" }
func (r11TimeoutErr) Timeout() bool   { return true }
func (r11TimeoutErr) Temporary() bool { return true }

func TestHTTPObfsReadHeaderAndBodyWithEOF(t *testing.T) {
	sc := &r11ScriptedConn{
		steps: []stepRead{
			{data: []byte("HTTP/1.1 101 Switching Protocols\r\n\r\npayload"), err: io.EOF},
		},
	}
	ho := NewHTTPObfs(sc, "example.com", "80", "/")
	buf := make([]byte, 32)
	n, err := ho.Read(buf)
	if err != nil {
		t.Fatalf("first Read error = %v, want nil", err)
	}
	if string(buf[:n]) != "payload" {
		t.Fatalf("first Read = %q, want %q", buf[:n], "payload")
	}
	n, err = ho.Read(buf)
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("second Read = (%d, %v), want (0, io.EOF)", n, err)
	}
}

func TestHTTPObfsReadTimeoutPreservesHeaderBuf(t *testing.T) {
	sc := &r11ScriptedConn{
		steps: []stepRead{
			{data: []byte("HTTP/1.1 101 Switching"), err: r11TimeoutErr{}},
			{data: []byte(" Protocols\r\n\r\nok"), err: nil},
		},
	}
	ho := NewHTTPObfs(sc, "example.com", "80", "/")
	buf := make([]byte, 32)
	if _, err := ho.Read(buf); err == nil {
		t.Fatal("expected timeout on partial header read")
	}
	n, err := ho.Read(buf)
	if err != nil {
		t.Fatalf("retry Read error = %v", err)
	}
	if string(buf[:n]) != "ok" {
		t.Fatalf("retry Read = %q, want %q", buf[:n], "ok")
	}
}
