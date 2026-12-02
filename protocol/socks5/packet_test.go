package socks5

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
)

// readStubConn is a net.Conn whose Read serves one canned datagram; only Read
// is reached by the parser, so the embedded nil interface covers the rest.
type readStubConn struct {
	net.Conn
	data []byte
}

func (c *readStubConn) Read(p []byte) (int, error) {
	return copy(p, c.data), nil
}

// readOne runs ReadFromAddrPort over a canned datagram.
func readOne(t *testing.T, data []byte) (int, netip.AddrPort, error) {
	t.Helper()
	pc := &PktConn{Conn: &readStubConn{data: data}}
	return pc.ReadFromAddrPort(make([]byte, 512))
}

// TestReadFromAddrPortRejectionsAreDroppable pins the datagram-dropped
// contract on the reply parser: every failure that consumed a datagram from
// the socket must carry netproxy.ErrDatagramDropped, so the consumer drops
// that one datagram instead of retiring the endpoint. (Port of
// olicesx/outbound 7f939b6.)
func TestReadFromAddrPortRejectionsAreDroppable(t *testing.T) {
	cases := map[string][]byte{
		"truncated header": {0, 0, 0, 0x01, 1, 2},                          // n < 10
		"fragment":         {0, 0, 1, 0x01, 1, 2, 3, 4, 0, 30, 9, 9},       // FRAG != 0
		"domain fast path": {0, 0, 0, 0x03, 1, 2, 3, 4, 0, 30, 9, 9},       // atyp domain
		"unknown atyp":     {0, 0, 0, 0x77, 1, 2, 3, 4, 0, 30, 9, 9},       // atyp 0x77
		"invalid tail":     {0, 0, 0, 0x04, 1, 2, 3, 4, 5, 6, 7, 8, 0, 30}, // IPv6 needs 22, n = 14
	}
	for name, data := range cases {
		_, _, err := readOne(t, data)
		if err == nil {
			t.Fatalf("%s: expected an error", name)
		}
		var dropped *netproxy.ErrDatagramDropped
		if !errors.As(err, &dropped) {
			t.Errorf("%s: err = %v, want the datagram-dropped contract", name, err)
		}
	}
}

// TestReadFromAddrPortCallerBufferIsNotDroppable covers the one rejection that
// is not a per-datagram event: the caller's buffer check returns before
// anything is read from the socket, so the datagram is still queued and must
// not carry the dropped contract.
func TestReadFromAddrPortCallerBufferIsNotDroppable(t *testing.T) {
	pc := &PktConn{Conn: &readStubConn{data: []byte{0, 0, 0, 0x01, 1, 2, 3, 4, 0, 30}}}
	_, _, err := pc.ReadFromAddrPort(make([]byte, 8))
	if err == nil {
		t.Fatal("expected the buffer-too-small error")
	}
	var dropped *netproxy.ErrDatagramDropped
	if errors.As(err, &dropped) {
		t.Fatalf("a pre-read precondition must not claim a datagram was dropped, got %v", err)
	}
}

// TestReadFromAddrPortHappyPath keeps the decode itself honest while the
// rejections change shape.
func TestReadFromAddrPortHappyPath(t *testing.T) {
	data := []byte{0, 0, 0, 0x01, 1, 2, 3, 4, 0, 30, 9, 9}
	n, ap, err := readOne(t, data)
	if err != nil {
		t.Fatalf("ReadFromAddrPort: %v", err)
	}
	if ap.String() != "1.2.3.4:30" {
		t.Fatalf("addr = %v, want 1.2.3.4:30", ap)
	}
	if n != 2 { // the two 0x09 payload bytes, shifted to the buffer head
		t.Fatalf("payload length = %d, want 2", n)
	}
}

// shortWriteConn accepts only part of every write and still reports success,
// the way a UDP socket can when the datagram exceeds its send buffer.
type shortWriteConn struct {
	net.Conn
	limit int
}

func (c *shortWriteConn) Write(p []byte) (int, error) {
	if len(p) > c.limit {
		return c.limit, nil
	}
	return len(p), nil
}

// TestWriteToAddrPortShortWriteIsAnError pins the fix for a silent truncation:
// a short write with a nil error used to be reported as (0, nil), telling the
// caller the datagram was sent when the header alone had left the socket.
func TestWriteToAddrPortShortWriteIsAnError(t *testing.T) {
	pc := &PktConn{Conn: &shortWriteConn{limit: 6}} // header is 3 + (1+4+2) = 10 bytes
	payload := []byte("datagram")
	n, err := pc.WriteToAddrPort(payload, netip.MustParseAddrPort("1.2.3.4:53"))
	if err == nil {
		t.Fatalf("short write reported success with n=%d", n)
	}
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("err = %v, want io.ErrShortWrite", err)
	}
	if n != 0 {
		t.Fatalf("n = %d, want 0 when the header alone did not fit", n)
	}
}

// TestWriteToAddrPortFullWriteReportsPayloadLength keeps the happy path honest:
// the returned count is the payload length, not the framed datagram's.
func TestWriteToAddrPortFullWriteReportsPayloadLength(t *testing.T) {
	var written []byte
	pc := &PktConn{Conn: &captureConn{onWrite: func(p []byte) (int, error) {
		written = append(written, p...)
		return len(p), nil
	}}}
	payload := []byte("hello")
	n, err := pc.WriteToAddrPort(payload, netip.MustParseAddrPort("1.2.3.4:53"))
	if err != nil || n != len(payload) {
		t.Fatalf("n=%d err=%v, want %d/nil", n, err, len(payload))
	}
	// RSV(2)+FRAG(1) + ATYP(1)+IPv4(4)+PORT(2) + payload
	if want := 3 + 7 + len(payload); len(written) != want {
		t.Fatalf("framed length = %d, want %d", len(written), want)
	}
}

type captureConn struct {
	net.Conn
	onWrite func([]byte) (int, error)
}

func (c *captureConn) Write(p []byte) (int, error) { return c.onWrite(p) }

// TestReadFromAddrPortOversizedReplyIsDropped pins the oversized-reply
// contract: a datagram whose payload does not fit the caller's buffer must be
// reported as a dropped datagram with io.ErrShortBuffer, never relayed
// truncated. A kernel recvfrom or a transport queue copy silently cuts to the
// buffer size, and a cut SOCKS UDP header still parses, so the old
// read-into-the-caller's-buffer path delivered a short payload as success.
func TestReadFromAddrPortOversizedReplyIsDropped(t *testing.T) {
	payload := bytes.Repeat([]byte{0xAB}, 4096)
	// RSV 0 0, FRAG 0, ATYP 1, 1.2.3.4, port 53, payload.
	wire := []byte{0, 0, 0, 1, 1, 2, 3, 4, 0, 53}
	wire = append(wire, payload...)

	pc := &PktConn{Conn: &readStubConn{data: wire}}
	small := make([]byte, 256)
	n, ap, err := pc.ReadFromAddrPort(small)
	if err == nil {
		t.Fatalf("oversized reply returned success with n=%d", n)
	}
	if !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("err = %v, want io.ErrShortBuffer", err)
	}
	var dropped *netproxy.ErrDatagramDropped
	if !errors.As(err, &dropped) {
		t.Fatalf("err = %v, must carry the datagram-dropped contract", err)
	}
	if ap != netip.MustParseAddrPort("1.2.3.4:53") {
		t.Fatalf("addr = %v, want 1.2.3.4:53", ap)
	}

	// A reply that fits is still delivered whole.
	pc = &PktConn{Conn: &readStubConn{data: wire}}
	big := make([]byte, 8192)
	n, _, err = pc.ReadFromAddrPort(big)
	if err != nil {
		t.Fatalf("ReadFromAddrPort: %v", err)
	}
	if n != len(payload) || !bytes.Equal(big[:n], payload) {
		t.Fatalf("payload length = %d, want %d", n, len(payload))
	}
}
