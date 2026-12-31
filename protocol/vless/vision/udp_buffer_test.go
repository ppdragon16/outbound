package vision

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
)

type bufferConn struct {
	*bytes.Buffer
}

func (c *bufferConn) Close() error                     { return nil }
func (c *bufferConn) LocalAddr() net.Addr              { return nil }
func (c *bufferConn) RemoteAddr() net.Addr             { return nil }
func (c *bufferConn) SetDeadline(time.Time) error      { return nil }
func (c *bufferConn) SetReadDeadline(time.Time) error  { return nil }
func (c *bufferConn) SetWriteDeadline(time.Time) error { return nil }

// frameVisionUDPDatagram builds the direct-read vision frame that carries one
// UDP datagram: [frame length][4-byte frame header][command][packet addr]
// [payload length][payload].
func frameVisionUDPDatagram(t *testing.T, addr netip.AddrPort, payload []byte) []byte {
	t.Helper()
	packetAddrLen := IPAddrToPacketAddrLength(addr)
	headerLen := 4 + 1 + packetAddrLen
	var framed bytes.Buffer
	var fl [2]byte
	binary.BigEndian.PutUint16(fl[:], uint16(headerLen))
	framed.Write(fl[:])
	framed.Write([]byte{0, 0, 0x02, 0x01})
	framed.WriteByte(2)
	addrBytes := make([]byte, packetAddrLen)
	if err := PutPacketAddr(addrBytes, addr); err != nil {
		t.Fatal(err)
	}
	framed.Write(addrBytes)
	var ll [2]byte
	binary.BigEndian.PutUint16(ll[:], uint16(len(payload)))
	framed.Write(ll[:])
	framed.Write(payload)
	return framed.Bytes()
}

// newVisionPacketConn wires a vision PacketConn over the given raw stream in
// direct-read mode: no handshake, and every read comes straight from the
// underlay, which is exactly the state after a vision handshake.
func newVisionPacketConn(framed []byte) (*PacketConn, *bufferConn) {
	underlay := &bufferConn{Buffer: bytes.NewBuffer(framed)}
	vc := &Conn{Conn: underlay, toReadDirect: true}
	vc.reader = readWrapper{directRead: true, vision: vc}
	return &PacketConn{Conn: vc, xudp: xudpBase{network: "udp"}}, underlay
}

// TestReadFromAcceptsDatagramWithFullRangeBuffer pins the buffer arithmetic of
// the vision UDP read path. dae sizes its DNS forward read buffer with the
// pool's largest bucket (65536 bytes), so len(p) reaches 65536 and a uint16
// cast wraps it to 0: every non-empty datagram then looks oversized, is
// drained and dropped, and all UDP (DNS in particular) over an XTLS/Vision
// node with xudp fails.
func TestReadFromAcceptsDatagramWithFullRangeBuffer(t *testing.T) {
	addr := netip.MustParseAddrPort("203.0.113.10:53")
	payload := bytes.Repeat([]byte{0xAB}, 100)
	for _, bufLen := range []int{1500, 65535, 65536} {
		pc, _ := newVisionPacketConn(frameVisionUDPDatagram(t, addr, payload))
		buf := make([]byte, bufLen)
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("ReadFrom with len(p)=%d: err = %v, want nil", bufLen, err)
		}
		if n != len(payload) {
			t.Fatalf("ReadFrom with len(p)=%d: n = %d, want %d", bufLen, n, len(payload))
		}
		if !bytes.Equal(buf[:n], payload) {
			t.Fatalf("ReadFrom with len(p)=%d: payload mismatch", bufLen)
		}
	}
}

// TestReadFromDrainsOversizedPayload keeps the genuine oversized case working:
// a caller buffer that really is too small must drop that one datagram, leave
// the stream aligned for the next frame, and report a short buffer rather than
// an untyped error or a desynchronized connection.
func TestReadFromDrainsOversizedPayload(t *testing.T) {
	payload := []byte("0123456789")
	addr := netip.MustParseAddrPort("203.0.113.10:53")
	framed := append(frameVisionUDPDatagram(t, addr, payload), frameVisionUDPDatagram(t, addr, []byte("NEXT"))...)

	pc, _ := newVisionPacketConn(framed)
	n, _, err := pc.ReadFrom(make([]byte, 4))
	if !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("ReadFrom err = %v, want io.ErrShortBuffer", err)
	}
	// The drop is a per-datagram event, not a session error: it must carry the
	// datagram-dropped contract so the consumer keeps the endpoint.
	var dropped *netproxy.ErrDatagramDropped
	if !errors.As(err, &dropped) {
		t.Fatalf("ReadFrom err = %v, want the datagram-dropped contract", err)
	}
	if n != 0 {
		t.Fatalf("n = %d, want 0", n)
	}
	rest := make([]byte, 4)
	n2, gotAddr, err := pc.ReadFrom(rest)
	if err != nil {
		t.Fatalf("second ReadFrom: %v", err)
	}
	if string(rest[:n2]) != "NEXT" {
		t.Fatalf("second payload = %q, want NEXT: the oversized frame was not drained", rest[:n2])
	}
	if gotAddr.String() != addr.String() {
		t.Fatalf("second addr = %v, want %v", gotAddr, addr)
	}
}

func TestXUDPKeepFrameReusesLastAddrUnmapped(t *testing.T) {
	mapped := netip.MustParseAddrPort("[::ffff:203.0.113.10]:53")
	want := netip.MustParseAddrPort("203.0.113.10:53")
	first := frameVisionUDPDatagram(t, mapped, []byte("ONE"))
	// Second frame: Keep (0x02) with frameLength == 4 (no address bytes).
	second := []byte{
		0x00, 0x04, // frameLength = 4
		0x00, 0x00, 0x02, 0x01, // Keep + OptionData
		0x00, 0x03, // payload length = 3
		'T', 'W', 'O',
	}
	pc, _ := newVisionPacketConn(append(first, second...))
	buf := make([]byte, 64)
	n1, ap1, err := pc.ReadFromAddrPort(buf)
	if err != nil || string(buf[:n1]) != "ONE" || ap1 != want {
		t.Fatalf("first read: n=%d ap=%v err=%v, want ONE %v", n1, ap1, err, want)
	}
	n2, ap2, err := pc.ReadFromAddrPort(buf)
	if err != nil || string(buf[:n2]) != "TWO" || ap2 != want {
		t.Fatalf("second read: n=%d ap=%v err=%v, want TWO %v", n2, ap2, err, want)
	}
}
