package obfs

import (
	"bytes"
	"errors"
	"net"
	"testing"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/transport/shadowsocksr/proto"
)

func TestTLS12TicketAuthPartialAppDataAfterServerHello(t *testing.T) {
	ob := newTLS12TicketAuth().(*tls12TicketAuth)
	ob.SetServerInfo(&ServerInfo{Key: []byte("0123456789abcdef"), IVLen: 16})
	_ = ob.GetData()
	if _, err := ob.Encode([]byte("client-init")); err != nil {
		t.Fatalf("Encode init: %v", err)
	}

	// Build minimal ServerHello (no CCS/Finished) followed by a split 0x17 record.
	sh := make([]byte, 90)
	sh[0] = 0x02
	sh[3] = byte(len(sh) - 4)
	sh[4], sh[5] = 0x03, 0x03
	for i := range 22 {
		sh[6+i] = byte(0x30 + i)
	}
	recSH := buildTLSRecord(0x16, sh)
	copy(recSH[33:33+proto.ObfsHMACSHA1Len], ob.hmacSHA1(recSH[11:11+22]))

	appRec := buildTLSRecord(0x17, []byte("hello-world"))
	firstChunk := append(append([]byte(nil), recSH...), appRec[:8]...)
	secondChunk := appRec[8:]

	out, sendBack, err := ob.Decode(firstChunk)
	if err != nil {
		t.Fatalf("Decode firstChunk: %v", err)
	}
	if !sendBack {
		t.Fatal("expected needSendBack=true once ServerHello + 0x17 header arrived")
	}
	if len(out) != 0 {
		t.Fatalf("unexpected decoded bytes from partial 0x17: %q", out)
	}

	// Complete handshake finish on TX side and feed remaining 0x17 bytes.
	if _, err := ob.Encode(nil); err != nil {
		t.Fatalf("Encode finish: %v", err)
	}
	out, sendBack, err = ob.Decode(secondChunk)
	if err != nil {
		t.Fatalf("Decode secondChunk: %v", err)
	}
	if sendBack || string(out) != "hello-world" {
		t.Fatalf("got (%q, %v), want (\"hello-world\", false)", out, sendBack)
	}
}

type failingWriteConn struct {
	chunkedWireConn
	failWrites bool
}

func (c *failingWriteConn) Write(p []byte) (int, error) {
	if c.failWrites {
		return 0, errors.New("write failed")
	}
	return c.chunkedWireConn.Write(p)
}

func TestObfsConnZeroWriteAndSendBackFailureSafety(t *testing.T) {
	ciph, err := ciphers.NewStreamCipher("aes-128-cfb", "pass")
	if err != nil {
		t.Fatal(err)
	}
	ob := newTLS12TicketAuth().(*tls12TicketAuth)
	_ = ob.GetData()
	wire := &failingWriteConn{}
	conn, err := NewConn(wire, ob)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetCipher(ciph)

	// Send ClientHello (moves handshakeStatus to 1).
	if _, err := conn.Write([]byte("init")); err != nil {
		t.Fatalf("initial Write: %v", err)
	}
	// External Write(nil) must be a no-op and NOT finalize handshakeStatus to 8.
	if n, err := conn.Write(nil); err != nil || n != 0 {
		t.Fatalf("Write(nil) = (%d, %v), want (0, nil)", n, err)
	}
	if ob.handshakeStatus.Load() != 1 {
		t.Fatalf("handshakeStatus after Write(nil) = %d, want 1", ob.handshakeStatus.Load())
	}

	// Now make writeSendBack fail while ServerHello + coalesced appData arrives.
	flight := buildServerHelloFlight(ob, false, false, []byte("coalesced-payload"))
	wire.reads = [][]byte{flight, buildTLSRecord(0x17, []byte("-tail"))}
	wire.failWrites = true

	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected Read to surface writeSendBack error")
	}
	if !ob.serverHelloDone.Load() {
		t.Fatal("serverHelloDone must be true even when writeSendBack fails")
	}
	// Subsequent reads must return preserved coalesced data and continue decoding 0x17.
	var got bytes.Buffer
	for range 2 {
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("subsequent Read: %v", err)
		}
		got.Write(buf[:n])
	}
	if got.String() != "coalesced-payload-tail" {
		t.Fatalf("got %q, want %q", got.String(), "coalesced-payload-tail")
	}
	var _ net.Conn = conn
}
