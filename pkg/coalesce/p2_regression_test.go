package coalesce

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestSetDeadlineZeroClearsFlushWriteDeadline(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() { _, _ = io.Copy(io.Discard, c2) }()

	cc := New(c1)
	if err := cc.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	// Clearing via SetDeadline(time.Time{}) must clear wdNano so Flush succeeds.
	if err := cc.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := cc.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := cc.Flush(); err != nil {
		t.Fatalf("Flush failed after SetDeadline(time.Time{}): %v", err)
	}
}
