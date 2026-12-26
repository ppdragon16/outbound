package coalesce

import (
	"bytes"
	"errors"
	"math"
	"net"
	"os"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/common"
)

type round12RecordConn struct {
	net.Conn
	buf bytes.Buffer
}

func (c *round12RecordConn) Write(b []byte) (int, error)      { return c.buf.Write(b) }
func (c *round12RecordConn) Read(b []byte) (int, error)       { return 0, nil }
func (c *round12RecordConn) Close() error                     { return nil }
func (c *round12RecordConn) LocalAddr() net.Addr              { return nil }
func (c *round12RecordConn) RemoteAddr() net.Addr             { return nil }
func (c *round12RecordConn) SetDeadline(time.Time) error      { return nil }
func (c *round12RecordConn) SetReadDeadline(time.Time) error  { return nil }
func (c *round12RecordConn) SetWriteDeadline(time.Time) error { return nil }

func TestDeadlineUnixNanoOutOfRangeClamping(t *testing.T) {
	farFuture := time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := common.DeadlineUnixNano(farFuture); got != math.MaxInt64 {
		t.Fatalf("DeadlineUnixNano(9999) = %d, want math.MaxInt64", got)
	}
	pre1678 := time.Date(1600, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := common.DeadlineUnixNano(pre1678); got != 1 {
		t.Fatalf("DeadlineUnixNano(1600) = %d, want 1", got)
	}

	raw := &round12RecordConn{}
	cc := New(raw)
	if err := cc.SetWriteDeadline(farFuture); err != nil {
		t.Fatalf("SetWriteDeadline(farFuture): %v", err)
	}
	if _, err := cc.Write([]byte("hello")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := cc.Flush(); err != nil {
		t.Fatalf("Flush with far-future deadline failed: %v", err)
	}
	if raw.buf.String() != "hello" {
		t.Fatalf("flushed bytes = %q, want %q", raw.buf.String(), "hello")
	}

	if err := cc.SetWriteDeadline(pre1678); err != nil {
		t.Fatalf("SetWriteDeadline(pre1678): %v", err)
	}
	if _, err := cc.Write([]byte("expired")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := cc.Flush(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Flush with pre-1678 deadline = %v, want os.ErrDeadlineExceeded", err)
	}
}
