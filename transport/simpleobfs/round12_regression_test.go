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

func (c *captureWriteConn) Write(b []byte) (int, error)      { return c.buf.Write(b) }
func (c *captureWriteConn) Read(b []byte) (int, error)       { return 0, nil }
func (c *captureWriteConn) Close() error                     { return nil }
func (c *captureWriteConn) LocalAddr() net.Addr              { return nil }
func (c *captureWriteConn) RemoteAddr() net.Addr             { return nil }
func (c *captureWriteConn) SetDeadline(time.Time) error      { return nil }
func (c *captureWriteConn) SetReadDeadline(time.Time) error  { return nil }
func (c *captureWriteConn) SetWriteDeadline(time.Time) error { return nil }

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

func TestHTTPObfsHostVariants(t *testing.T) {
	tests := []struct {
		name     string
		host     string
		port     string
		wantHost string
	}{
		{
			name:     "host with explicit port",
			host:     "example.com:8080",
			port:     "80",
			wantHost: "Host: example.com:8080\r\n",
		},
		{
			name:     "host with explicit port overrides default port",
			host:     "example.com:8080",
			port:     "443",
			wantHost: "Host: example.com:8080\r\n",
		},
		{
			name:     "bracketed ipv6 with port",
			host:     "[2001:db8::1]:8080",
			port:     "443",
			wantHost: "Host: [2001:db8::1]:8080\r\n",
		},
		{
			name:     "bracketed ipv6 without port",
			host:     "[2001:db8::1]",
			port:     "443",
			wantHost: "Host: [2001:db8::1]:443\r\n",
		},
		{
			name:     "ipv6 with zone id",
			host:     "fe80::1%eth0",
			port:     "443",
			wantHost: "Host: [fe80::1]:443\r\n",
		},
		{
			name:     "bracketed ipv6 with zone id and port",
			host:     "[fe80::1%eth0]:8080",
			port:     "80",
			wantHost: "Host: [fe80::1]:8080\r\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			capConn := &captureWriteConn{}
			obfs := NewHTTPObfs(capConn, tc.host, tc.port, "/")
			if _, err := obfs.Write([]byte("payload")); err != nil {
				t.Fatalf("Write(%q, %q) failed: %v", tc.host, tc.port, err)
			}
			out := capConn.buf.String()
			if !strings.Contains(out, tc.wantHost) {
				t.Fatalf("got request:\n%s\nwant header %q", out, tc.wantHost)
			}
		})
	}
}
