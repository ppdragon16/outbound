package vless

import (
	"errors"
	"net"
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
