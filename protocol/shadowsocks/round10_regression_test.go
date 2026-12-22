package shadowsocks

import (
	"testing"

	"github.com/daeuniverse/outbound/protocol"
)

func TestNewDialerRejectsUnknownCipherWithoutPanic(t *testing.T) {
	_, err := NewDialer(nil, protocol.Header{
		Cipher:       "no-such-cipher",
		Password:     "pass",
		ProxyAddress: "127.0.0.1:8388",
	})
	if err == nil {
		t.Fatal("expected error for unknown shadowsocks cipher")
	}
}
