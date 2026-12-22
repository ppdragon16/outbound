package shadowsocks_stream

import (
	"testing"

	"github.com/daeuniverse/outbound/ciphers"
)

type noopPacketConn struct {
	PacketConn
}

func (noopPacketConn) WriteTo(p []byte, addr string) (int, error) {
	return len(p), nil
}

func TestWriteTransportInPlaceValidatesBufferAndIVLen(t *testing.T) {
	ciph, err := ciphers.NewStreamCipher("aes-256-cfb", "secret")
	if err != nil {
		t.Fatalf("NewStreamCipher: %v", err)
	}
	uc := &UdpConn{
		PacketConn: noopPacketConn{},
		cipher:     ciph,
		proxyAddr:  "127.0.0.1:8388",
	}
	wantIV := uc.InfoIVLen()
	if wantIV <= 0 {
		t.Fatalf("unexpected InfoIVLen = %d", wantIV)
	}

	// nil buffer
	if err := uc.WriteTransportInPlace(nil, wantIV); err == nil {
		t.Fatal("nil buf unexpectedly succeeded")
	}
	// short buffer with spare capacity must fail without overwriting backing array
	backing := make([]byte, wantIV+8)
	for i := range backing {
		backing[i] = 0xAA
	}
	if err := uc.WriteTransportInPlace(backing[:wantIV-1], wantIV); err == nil {
		t.Fatal("short buf unexpectedly succeeded")
	}
	for i, b := range backing {
		if b != 0xAA {
			t.Fatalf("backing[%d] mutated to 0x%02x on rejected short buf", i, b)
		}
	}
	// mismatched ivLen
	if err := uc.WriteTransportInPlace(make([]byte, wantIV+8), wantIV-1); err == nil {
		t.Fatal("mismatched ivLen unexpectedly succeeded")
	}
	if err := uc.WriteTransportInPlace(make([]byte, wantIV+8), -1); err == nil {
		t.Fatal("negative ivLen unexpectedly succeeded")
	}
	// valid call must succeed
	valid := make([]byte, wantIV+5)
	copy(valid[wantIV:], "hello")
	if err := uc.WriteTransportInPlace(valid, wantIV); err != nil {
		t.Fatalf("valid WriteTransportInPlace failed: %v", err)
	}
}
