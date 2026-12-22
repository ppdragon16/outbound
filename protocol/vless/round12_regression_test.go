package vless

import (
	"bytes"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/vmess"
)

type partialFailConn struct {
	net.Conn
	writes int
}

func (c *partialFailConn) Write(b []byte) (int, error) {
	c.writes++
	return 4, errors.New("partial write fail")
}
func (c *partialFailConn) Read(b []byte) (int, error)      { return 0, errors.New("eof") }
func (c *partialFailConn) Close() error                    { return nil }
func (c *partialFailConn) LocalAddr() net.Addr             { return nil }
func (c *partialFailConn) RemoteAddr() net.Addr            { return nil }
func (c *partialFailConn) SetDeadline(time.Time) error     { return nil }
func (c *partialFailConn) SetReadDeadline(time.Time) error { return nil }
func (c *partialFailConn) SetWriteDeadline(time.Time) error {
	return nil
}

func TestConnPartialHeaderWriteSetsWriteBroken(t *testing.T) {
	raw := &partialFailConn{}
	conn := &Conn{
		Conn:   raw,
		cmdKey: make([]byte, 16),
		metadata: Metadata{
			Metadata: vmess.Metadata{
				Metadata: protocol.Metadata{
					Type:     protocol.MetadataTypeDomain,
					Hostname: "example.com",
					Port:     443,
					IsClient: true,
				},
				Network: "tcp",
			},
		},
	}

	if _, err := conn.Write([]byte("first")); err == nil {
		t.Fatal("first Write unexpectedly succeeded")
	}
	if raw.writes != 1 {
		t.Fatalf("writes after first Write = %d, want 1", raw.writes)
	}

	// Second Write must immediately return sticky writeErr without writing a
	// second VLESS header onto the partially written stream.
	if _, err := conn.Write([]byte("second")); err == nil {
		t.Fatal("second Write unexpectedly succeeded")
	}
	if raw.writes != 1 {
		t.Fatalf("writes after second Write = %d, want 1 (writeBroken must block retries)", raw.writes)
	}
}

type tailTimeoutConn struct {
	net.Conn
	writes  int
	written bytes.Buffer
	failOn  int
}

func (c *tailTimeoutConn) Write(b []byte) (int, error) {
	c.writes++
	if c.writes == c.failOn {
		return 0, os.ErrDeadlineExceeded
	}
	return c.written.Write(b)
}
func (c *tailTimeoutConn) Read(b []byte) (int, error)       { return 0, errors.New("eof") }
func (c *tailTimeoutConn) Close() error                     { return nil }
func (c *tailTimeoutConn) LocalAddr() net.Addr              { return nil }
func (c *tailTimeoutConn) RemoteAddr() net.Addr             { return nil }
func (c *tailTimeoutConn) SetDeadline(time.Time) error      { return nil }
func (c *tailTimeoutConn) SetReadDeadline(time.Time) error  { return nil }
func (c *tailTimeoutConn) SetWriteDeadline(time.Time) error { return nil }

func TestTCPFirstWriteTailErrorDoesNotBrickHealthyStream(t *testing.T) {
	raw := &tailTimeoutConn{failOn: 2}
	conn := &Conn{
		Conn:   raw,
		cmdKey: make([]byte, 16),
		metadata: Metadata{
			Metadata: vmess.Metadata{
				Metadata: protocol.Metadata{
					Type:     protocol.MetadataTypeDomain,
					Hostname: "example.com",
					Port:     443,
					IsClient: true,
				},
				Network: "tcp",
			},
		},
	}

	payload := bytes.Repeat([]byte("A"), 80*1024)
	n, err := conn.Write(payload)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("first Write err = %v, want os.ErrDeadlineExceeded", err)
	}
	if n <= 0 || n >= len(payload) {
		t.Fatalf("first Write n = %d, want 0 < n < %d", n, len(payload))
	}

	// Resuming the remaining TCP bytes after a transient write timeout must succeed.
	n2, err := conn.Write(payload[n:])
	if err != nil {
		t.Fatalf("resumed TCP Write failed: %v", err)
	}
	if n2 != len(payload)-n {
		t.Fatalf("resumed TCP Write n = %d, want %d", n2, len(payload)-n)
	}
}

func TestUDPFirstWriteTailErrorStillSetsWriteBroken(t *testing.T) {
	raw := &tailTimeoutConn{failOn: 2}
	conn := &Conn{
		Conn:   raw,
		cmdKey: make([]byte, 16),
		metadata: Metadata{
			Metadata: vmess.Metadata{
				Metadata: protocol.Metadata{
					Type:     protocol.MetadataTypeDomain,
					Hostname: "example.com",
					Port:     53,
					IsClient: true,
				},
				Network: "udp",
			},
		},
	}

	// 65535-byte UDP payload + 2-byte length prefix + VLESS header exceeds 64 KiB maxCoalesceLen.
	payload := bytes.Repeat([]byte("U"), 65535)
	if _, err := conn.Write(payload); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("first UDP Write err = %v, want os.ErrDeadlineExceeded", err)
	}
	writesBefore := raw.writes
	if _, err := conn.Write([]byte("next")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("second UDP Write err = %v, want sticky os.ErrDeadlineExceeded", err)
	}
	if raw.writes != writesBefore {
		t.Fatalf("second UDP Write touched underlay (%d -> %d); expected writeBroken", writesBefore, raw.writes)
	}
}
