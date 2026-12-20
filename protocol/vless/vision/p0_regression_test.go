package vision

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"sync"
	"testing"
)

// TestFilterTLSOutOfBoundsSessionIDLen verifies FilterTLS does not panic when
// a malformed ServerHello advertises a sessionIDLen past the buffer end.
func TestFilterTLSOutOfBoundsSessionIDLen(t *testing.T) {
	buf := make([]byte, 80)
	buf[0], buf[1], buf[2] = 0x16, 0x03, 0x03
	binary.BigEndian.PutUint16(buf[3:5], uint16(len(buf)-5))
	buf[5] = tlsHandshakeTypeServerHello
	buf[43] = 200 // exceeds remaining bytes in buf

	vc := &Conn{packetsToFilter: 4}
	vc.FilterTLS(buf)
	if vc.cipher != 0 {
		t.Fatalf("cipher = %#x, want 0 for out-of-bounds sessionIDLen", vc.cipher)
	}
}

// TestReadPacketAddrRejectsMalformedInput verifies truncated and unsupported
// packet addresses return errors rather than panicking on slice bounds.
func TestReadPacketAddrRejectsMalformedInput(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{name: "empty", data: nil},
		{name: "too_short_3B", data: []byte{2, 0, 53}},
		{name: "ipv4_truncated", data: []byte{2, 0, 53, 1, 127, 0}},
		{name: "ipv6_truncated", data: []byte{2, 0, 53, 3, 0, 0, 0, 0, 0, 0}},
		{name: "domain_unsupported", data: []byte{2, 0, 53, 2, 3, 'a', '.', 'b'}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ReadPacketAddr(tc.data); err == nil {
				t.Fatalf("ReadPacketAddr(%x) succeeded, want error", tc.data)
			}
		})
	}
}

// TestPacketConnReadFromIteratesManyKeepAlives verifies ReadFromAddrPort loops
// instead of recursing on KeepAlive/option-less frames, drains trailing
// KeepAlive bytes, and rejects frameLength < 4.
func TestPacketConnReadFromIteratesManyKeepAlives(t *testing.T) {
	t.Run("frameLength_lt_4", func(t *testing.T) {
		wire := []byte{0x00, 0x03, 0, 0, 0x04, 0x00}
		pc, _ := newVisionPacketConn(wire)
		if _, _, err := pc.ReadFromAddrPort(make([]byte, 64)); err == nil {
			t.Fatal("expected error for frameLength < 4")
		}
	})

	t.Run("many_keepalives_and_trailing_bytes", func(t *testing.T) {
		var stream bytes.Buffer
		// 10,000 KeepAlive frames (including 2 extra metadata bytes each)
		// followed by one real UDP datagram.
		for range 10000 {
			stream.Write([]byte{0x00, 0x06, 0x00, 0x00, 0x04, 0x00, 0xDE, 0xAD})
		}
		addr := netip.MustParseAddrPort("203.0.113.10:53")
		want := []byte("after-keepalives")
		stream.Write(frameVisionUDPDatagram(t, addr, want))

		pc, _ := newVisionPacketConn(stream.Bytes())
		buf := make([]byte, 128)
		n, gotAddr, err := pc.ReadFromAddrPort(buf)
		if err != nil {
			t.Fatalf("ReadFromAddrPort: %v", err)
		}
		if gotAddr != addr || !bytes.Equal(buf[:n], want) {
			t.Fatalf("got (%v, %q), want (%v, %q)", gotAddr, buf[:n], addr, want)
		}
	})
}

// TestVisionConcurrentReadWriteFilterNoRace exercises concurrent Read and Write
// while FilterTLS is active, ensuring filterMu eliminates data races.
func TestVisionConcurrentReadWriteFilterNoRace(t *testing.T) {
	// Build a Vision stream carrying a TLS ServerHello chunk for Read().
	serverHello := make([]byte, 90)
	serverHello[0], serverHello[1], serverHello[2] = 0x16, 0x03, 0x03
	binary.BigEndian.PutUint16(serverHello[3:5], uint16(len(serverHello)-5))
	serverHello[5] = tlsHandshakeTypeServerHello

	var readWire bytes.Buffer
	userUUID := make([]byte, 16)
	if err := writePadding(&readWire, serverHello, commandPaddingEnd, userUUID, false); err != nil {
		t.Fatal(err)
	}

	overlay := &recordingOverlayConn{}
	readBuf := &bufferConn{Buffer: bytes.NewBuffer(readWire.Bytes())}
	vc := &Conn{
		Conn:                       readBuf,
		overlayConn:                overlay,
		userUUID:                   userUUID,
		packetsToFilter:            6,
		readFilterUUID:             true,
		writeFilterApplicationData: true,
	}
	vc.reader = &readWrapper{vision: vc}
	vc.writer = &writeWrapper{vision: vc}
	// Route reader through readBuf while writer goes to overlay.
	vc.overlayConn = &splitConn{r: readBuf, w: overlay}

	clientHello := []byte{0x16, 0x03, 0x01, 0x00, 0x05, tlsHandshakeTypeClientHello, 0, 0, 0, 0}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 128)
		_, _ = vc.Read(buf)
	}()
	go func() {
		defer wg.Done()
		_, _ = vc.Write(clientHello)
	}()
	wg.Wait()
}

type splitConn struct {
	*bufferConn
	r io.Reader
	w io.Writer
}

func (s *splitConn) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s *splitConn) Write(p []byte) (int, error) { return s.w.Write(p) }

// TestVisionWriteToNonStructAndEOF verifies WriteTo does not panic on a
// non-struct io.Writer (io.Discard) or non-TCP underlay and returns nil on EOF.
func TestVisionWriteToNonStructAndEOF(t *testing.T) {
	payload := []byte("hello-writeto")
	var wire bytes.Buffer
	userUUID := make([]byte, 16)
	if err := writePadding(&wire, payload, commandPaddingEnd, userUUID, false); err != nil {
		t.Fatal(err)
	}
	underlay := &bufferConn{Buffer: bytes.NewBuffer(wire.Bytes())}
	vc := &Conn{
		Conn:           underlay,
		overlayConn:    underlay,
		userUUID:       userUUID,
		readFilterUUID: true,
	}
	vc.reader = &readWrapper{vision: vc}

	n, err := vc.WriteTo(io.Discard)
	if err != nil {
		t.Fatalf("WriteTo(io.Discard) err = %v, want nil", err)
	}
	if n != int64(len(payload)) {
		t.Fatalf("WriteTo wrote %d bytes, want %d", n, len(payload))
	}
}

// TestVisionDirectTransitionEmptyBuffersFallsThrough verifies that when
// commandPaddingDirect sees non-nil but empty input/rawInput buffers, Read
// falls through to a direct underlay read instead of returning (0, nil).
func TestVisionDirectTransitionEmptyBuffersFallsThrough(t *testing.T) {
	underlay := &bufferConn{Buffer: bytes.NewBufferString("direct-payload")}
	vc := &Conn{
		Conn:            underlay,
		overlayConn:     underlay,
		readLastCommand: commandPaddingDirect,
		input:           bytes.NewReader(nil),
		rawInput:        bytes.NewBuffer(nil),
	}
	vc.reader = &readWrapper{vision: vc}

	buf := make([]byte, 32)
	n, err := vc.Read(buf)
	if err != nil {
		t.Fatalf("Read err = %v, want nil", err)
	}
	if n == 0 || string(buf[:n]) != "direct-payload" {
		t.Fatalf("Read = (%d, %q), want direct-payload", n, buf[:n])
	}
}

// TestWritePaddingChunksOversizedPayloads verifies payloads exceeding 65535
// bytes are split into multiple Vision frames so uint16 contentLen never wraps.
func TestWritePaddingChunksOversizedPayloads(t *testing.T) {
	want := bytes.Repeat([]byte("0123456789abcdef"), 10000) // 160,000 bytes > 65535
	userUUID := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	var wire bytes.Buffer
	if err := writePadding(&wire, want, commandPaddingEnd, userUUID, false); err != nil {
		t.Fatalf("writePadding: %v", err)
	}

	underlay := &bufferConn{Buffer: bytes.NewBuffer(wire.Bytes())}
	vc := &Conn{
		Conn:           underlay,
		overlayConn:    underlay,
		userUUID:       userUUID,
		readFilterUUID: true,
	}
	vc.reader = &readWrapper{vision: vc}

	got, err := io.ReadAll(vc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("decoded %d bytes, want %d bytes", len(got), len(want))
	}
}
