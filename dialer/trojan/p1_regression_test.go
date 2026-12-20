package trojan

import (
	"testing"

	"github.com/daeuniverse/outbound/dialer"
)

func TestTrojanMalformedSSEncryptionReturnsErrorNotPanic(t *testing.T) {
	tr := &Trojan{
		Server:     "127.0.0.1",
		Port:       443,
		Password:   "pw",
		Encryption: "ss;aes-128-gcm", // missing third field
	}
	if _, err := tr.Dialer(&dialer.ExtraOption{TlsImplementation: "tls"}, nil); err == nil {
		t.Fatal("expected error for malformed ss encryption string")
	}
}
