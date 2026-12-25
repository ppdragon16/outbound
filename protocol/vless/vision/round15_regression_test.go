package vision

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"testing"
)

type failOverlayConn struct {
	net.Conn
	buf     bytes.Buffer
	partial int
	writes  int
	fail    bool
}

func (c *failOverlayConn) Write(p []byte) (int, error) {
	c.writes++
	if c.fail {
		n := min(c.partial, len(p))
		c.buf.Write(p[:n])
		return n, errors.New("injected write failure")
	}
	return c.buf.Write(p)
}

func TestVisionDefersStateUntilWriteSucceedsAndLatchesWriteBroken(t *testing.T) {
	// Zero-byte write error must keep needHandshake=true and writeFilterApplicationData=true.
	fc := &failOverlayConn{fail: true, partial: 0}
	vc := &Conn{
		overlayConn:                fc,
		needHandshake:              true,
		writeFilterApplicationData: true,
		userUUID:                   make([]byte, 16),
	}
	vc.writer = &writeWrapper{vision: vc}

	if err := vc.write([]byte("plain-not-tls")); err == nil {
		t.Fatal("expected handshake write to fail")
	}
	if !vc.needHandshake {
		t.Fatal("needHandshake was cleared despite failed write")
	}
	if vc.writeBroken {
		t.Fatal("zero-byte write error should not latch writeBroken")
	}

	// Non-TLS branch after handshake: 0-byte failure must not flip writeFilterApplicationData.
	vc.needHandshake = false
	if err := vc.write([]byte("plain-not-tls")); err == nil {
		t.Fatal("expected non-TLS write to fail")
	}
	if !vc.writeFilterApplicationData {
		t.Fatal("writeFilterApplicationData was cleared despite failed write")
	}

	// Partial write must latch writeBroken so subsequent writes fail immediately.
	fc.partial = 4
	if err := vc.write([]byte("plain-not-tls")); err == nil {
		t.Fatal("expected partial write to fail")
	}
	if !vc.writeBroken {
		t.Fatal("partial write did not latch writeBroken")
	}
	writesBefore := fc.writes
	if err := vc.write([]byte("again")); err == nil {
		t.Fatal("expected write after writeBroken to fail")
	}
	if fc.writes != writesBefore {
		t.Fatal("write after writeBroken must not touch underlay")
	}

	// PacketConn XUDP: 0-byte write error must keep needHandshake=true; partial write latches writeBroken.
	pfc := &failOverlayConn{fail: true, partial: 0}
	pvc := &Conn{overlayConn: pfc, needHandshake: true}
	pvc.writer = &writeWrapper{vision: pvc}
	pc := &PacketConn{Conn: pvc}
	ap := netip.MustParseAddrPort("1.1.1.1:53")
	if _, err := pc.WriteToAddrPort([]byte("dns"), ap); err == nil {
		t.Fatal("expected PacketConn write to fail")
	}
	if !pc.needHandshake {
		t.Fatal("PacketConn cleared needHandshake despite failed write")
	}
	pfc.partial = 3
	if _, err := pc.WriteToAddrPort([]byte("dns"), ap); err == nil {
		t.Fatal("expected partial PacketConn write to fail")
	}
	if !pc.writeBroken {
		t.Fatal("PacketConn partial write did not latch writeBroken")
	}
}

type failOnCallOverlayConn struct {
	net.Conn
	failAt int
	calls  int
	writes int
}

func (c *failOnCallOverlayConn) Write(p []byte) (int, error) {
	c.calls++
	c.writes++
	if c.calls >= c.failAt {
		return 0, errors.New("injected second-chunk write failure")
	}
	return len(p), nil
}

func TestVisionSplitWriteP2FailureLatchesWriteBrokenAndBlocksDirectWrite(t *testing.T) {
	// Payload of size BufferSize triggers ReshapeBytes split (p, p2 != nil).
	// First chunk p succeeds (setting writeFilterApplicationData=false for non-TLS),
	// then p2 fails with 0 bytes written: Conn.Write must latch writeBroken and block
	// subsequent Conn.Write calls even though writeFilterApplicationData is now false.
	fc := &failOnCallOverlayConn{failAt: 2}
	vc := &Conn{
		overlayConn:                fc,
		needHandshake:              false,
		writeFilterApplicationData: true,
	}
	vc.writer = &writeWrapper{vision: vc}

	payload := bytes.Repeat([]byte("A"), BufferSize)
	if n, err := vc.Write(payload); err == nil || n != 0 {
		t.Fatalf("expected split Write to fail on p2: n=%d err=%v", n, err)
	}
	if !vc.writeBroken {
		t.Fatal("p2 failure after p succeeded must latch writeBroken")
	}
	writesBefore := fc.writes
	if n, err := vc.Write([]byte("retry")); err == nil || n != 0 {
		t.Fatalf("expected retry Write after writeBroken to fail: n=%d err=%v", n, err)
	}
	if fc.writes != writesBefore {
		t.Fatalf("Conn.Write bypassed writeBroken when writeFilterApplicationData=%v", vc.writeFilterApplicationData)
	}
}
