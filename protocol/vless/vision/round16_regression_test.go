package vision

import (
	"crypto/tls"
	"errors"
	"net"
	"testing"
)

func TestVisionErrNotTLS13LatchesWriteBroken(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	fc := &failOverlayConn{}
	// Unhandshaked *tls.Conn reports ConnectionState().Version == 0 != TLS 1.3.
	vc := &Conn{
		overlayConn:                fc,
		tlsConn:                    tls.Client(c1, &tls.Config{ServerName: "example.com"}),
		needHandshake:              true,
		writeFilterApplicationData: true,
		userUUID:                   make([]byte, 16),
	}
	vc.writer = &writeWrapper{vision: vc}

	if err := vc.write([]byte("hello")); !errors.Is(err, ErrNotTLS13) {
		t.Fatalf("first write err = %v, want ErrNotTLS13", err)
	}
	if !vc.writeBroken || !errors.Is(vc.writeErr, ErrNotTLS13) {
		t.Fatalf("expected writeBroken=true with ErrNotTLS13, got broken=%v err=%v", vc.writeBroken, vc.writeErr)
	}
	if vc.tlsConn != nil {
		t.Fatal("expected tlsConn to be cleared on ErrNotTLS13")
	}

	writesBefore := fc.writes
	if err := vc.write([]byte("second")); !errors.Is(err, ErrNotTLS13) {
		t.Fatalf("second write err = %v, want ErrNotTLS13", err)
	}
	if fc.writes != writesBefore {
		t.Fatalf("second write touched underlay (%d -> %d) after ErrNotTLS13", writesBefore, fc.writes)
	}
}
