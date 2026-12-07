package vision

import (
	"encoding/binary"
	"testing"
)

// TestFilterTLSServerHelloLengthDoesNotWrap pins the 16-bit record length
// handling: with the counter stored as a uint16, a 0xFFFF record length plus
// the 5-byte header wrapped to 4 and the filter stopped tracking a ServerHello
// that had barely started.
func TestFilterTLSServerHelloLengthDoesNotWrap(t *testing.T) {
	// TLS record: 16 03 03 <len:0xFFFF> then a ServerHello handshake byte.
	buf := make([]byte, 128)
	buf[0], buf[1], buf[2] = 0x16, 0x03, 0x03
	binary.BigEndian.PutUint16(buf[3:5], 0xFFFF)
	buf[5] = tlsHandshakeTypeServerHello

	vc := &Conn{packetsToFilter: 2}
	vc.FilterTLS(buf)

	// The whole packet is consumed from the announced length. A uint16 counter
	// would have wrapped to 4, consumed that, and disabled filtering.
	want := 0xFFFF + 5 - len(buf)
	if vc.remainingServerHello != want {
		t.Fatalf("remainingServerHello = %d, want %d (no uint16 wrap)", vc.remainingServerHello, want)
	}
	if vc.packetsToFilter == 0 {
		t.Fatal("filtering was disabled as if the ServerHello had been fully seen")
	}
}
