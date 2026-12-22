package obfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/transport/shadowsocksr/proto"
)

type chunkedWireConn struct {
	reads  [][]byte
	writes bytes.Buffer
}

func (c *chunkedWireConn) Read(p []byte) (int, error) {
	if len(c.reads) == 0 {
		return 0, io.EOF
	}
	cur := c.reads[0]
	n := copy(p, cur)
	if n == len(cur) {
		c.reads = c.reads[1:]
	} else {
		c.reads[0] = cur[n:]
	}
	return n, nil
}

func (c *chunkedWireConn) Write(p []byte) (int, error)      { return c.writes.Write(p) }
func (c *chunkedWireConn) Close() error                     { return nil }
func (c *chunkedWireConn) LocalAddr() net.Addr              { return nil }
func (c *chunkedWireConn) RemoteAddr() net.Addr             { return nil }
func (c *chunkedWireConn) SetDeadline(time.Time) error      { return nil }
func (c *chunkedWireConn) SetReadDeadline(time.Time) error  { return nil }
func (c *chunkedWireConn) SetWriteDeadline(time.Time) error { return nil }

func buildTLSRecord(recType byte, payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0], out[1], out[2] = recType, 0x03, 0x03
	binary.BigEndian.PutUint16(out[3:5], uint16(len(payload)))
	copy(out[5:], payload)
	return out
}

func buildServerHelloFlight(t *tls12TicketAuth, includeTicket bool, badHMAC bool, appPayloads ...[]byte) []byte {
	// ServerHello payload: handshake hdr (4) + version (2) + random (32) +
	// session_id_len (1) + session_id (32) + cipher+comp (3) + ext (16) = 90 bytes
	// -> total record = 95 bytes (> 76B).
	sh := make([]byte, 90)
	sh[0] = 0x02 // ServerHello
	sh[3] = byte(len(sh) - 4)
	sh[4], sh[5] = 0x03, 0x03 // TLS 1.2
	for i := 0; i < 22; i++ {
		sh[6+i] = byte(0xA0 + i)
	}
	sh[38] = 32 // session id length
	recSH := buildTLSRecord(0x16, sh)
	hash := t.hmacSHA1(recSH[11 : 11+22])
	copy(recSH[33:33+proto.ObfsHMACSHA1Len], hash)
	if badHMAC {
		recSH[33] ^= 0xFF
	}

	var flight bytes.Buffer
	flight.Write(recSH)
	if includeTicket {
		ticket := make([]byte, 64)
		ticket[0] = 0x04 // NewSessionTicket
		flight.Write(buildTLSRecord(0x16, ticket))
	}
	flight.Write(buildTLSRecord(0x14, []byte{0x01})) // ChangeCipherSpec
	flight.Write(buildTLSRecord(0x16, make([]byte, 32)))
	for _, p := range appPayloads {
		flight.Write(buildTLSRecord(0x17, p))
	}
	return flight.Bytes()
}

func newTestTLS12Conn(wire *chunkedWireConn) (*Conn, *tls12TicketAuth) {
	ob := newTLS12TicketAuth().(*tls12TicketAuth)
	ob.SetData(ob.GetData())
	ob.SetServerInfo(&ServerInfo{
		Host: "example.com",
		Port: 443,
		Key:  []byte("0123456789abcdef"),
	})
	c := &Conn{
		Conn:                wire,
		Obfs:                ob,
		underPostdecryptBuf: new(bytes.Buffer),
		init:                true,
	}
	return c, ob
}

func TestTLS12TicketAuthFragmentedServerHelloAndCoalescedAppData(t *testing.T) {
	t.Run("fragmented_across_76B_boundary", func(t *testing.T) {
		wire := &chunkedWireConn{}
		c, ob := newTestTLS12Conn(wire)

		// Initial Write sends ClientHello and advances handshakeStatus to 1.
		if _, err := c.Write([]byte("client-initial")); err != nil {
			t.Fatalf("initial Write: %v", err)
		}
		clientHelloLen := wire.writes.Len()

		flight := buildServerHelloFlight(ob, true, false)
		appRec := buildTLSRecord(0x17, []byte("hello-ssr"))
		// Split ServerHello flight at 80 bytes (past old 76B check, mid-flight!)
		// and split appRec into two pieces as well.
		wire.reads = [][]byte{
			flight[:80],
			flight[80:],
			appRec[:7],
			appRec[7:],
		}

		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("Read failed on fragmented ServerHello flight: %v", err)
		}
		if got := string(buf[:n]); got != "hello-ssr" {
			t.Fatalf("Read = %q, want \"hello-ssr\"", got)
		}
		if wire.writes.Len() <= clientHelloLen {
			t.Fatal("expected Client Finished + queued client data to be written after ServerHello flight")
		}
	})

	t.Run("coalesced_appdata_with_server_hello", func(t *testing.T) {
		wire := &chunkedWireConn{}
		c, ob := newTestTLS12Conn(wire)

		if _, err := c.Write([]byte("client-initial")); err != nil {
			t.Fatalf("initial Write: %v", err)
		}
		clientHelloLen := wire.writes.Len()

		// Server delivers ServerHello + NewSessionTicket + CCS + Finished +
		// ApplicationData in a single TCP segment.
		combined := buildServerHelloFlight(ob, true, false, []byte("coalesced-1"), []byte("-and-2"))
		wire.reads = [][]byte{combined}

		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("Read failed on coalesced ServerHello+AppData: %v", err)
		}
		if got := string(buf[:n]); got != "coalesced-1-and-2" {
			t.Fatalf("Read = %q, want \"coalesced-1-and-2\"", got)
		}
		if wire.writes.Len() <= clientHelloLen {
			t.Fatal("expected Client Finished to be sent even when AppData coalesced with ServerHello")
		}
		if ob.handshakeStatus.Load() != 8 {
			t.Fatalf("handshakeStatus = %d, want 8", ob.handshakeStatus.Load())
		}
	})

	t.Run("rejects_bad_hmac", func(t *testing.T) {
		wire := &chunkedWireConn{}
		c, ob := newTestTLS12Conn(wire)

		if _, err := c.Write([]byte("client-initial")); err != nil {
			t.Fatalf("initial Write: %v", err)
		}
		wire.reads = [][]byte{buildServerHelloFlight(ob, false, true)}

		buf := make([]byte, 64)
		_, err := c.Read(buf)
		if !errors.Is(err, proto.ErrTLS12TicketAuthHMACError) {
			t.Fatalf("Read bad HMAC err = %v, want ErrTLS12TicketAuthHMACError", err)
		}
	})
}
