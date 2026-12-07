package vmess

import (
	"bytes"
	"testing"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/protocol"
)

// TestNewDialerPasswordMapping pins the UUID mapping rule: a valid UUID is used
// verbatim, and any other password is hashed to UUIDv5. The old length test
// (32..36 bytes) neither hashed nor parsed a secret of that size, so such a
// link failed to build a dialer at all.
func TestNewDialerPasswordMapping(t *testing.T) {
	build := func(password string) *Dialer {
		t.Helper()
		d, err := NewDialer(nil, protocol.Header{ProxyAddress: "127.0.0.1:443", Password: password, Cipher: "auto"})
		if err != nil {
			t.Fatalf("NewDialer(%q): %v", password, err)
		}
		return d.(*Dialer)
	}

	// 34 bytes: inside the old 32..36 window, but not a UUID.
	const secret = "0123456789abcdef0123456789abcdef01"
	if len(secret) != 34 {
		t.Fatalf("fixture is %d bytes, want 34", len(secret))
	}
	if got, want := build(secret).key, build(common.StringToUUID5(secret)).key; !bytes.Equal(got, want) {
		t.Fatal("a 34-byte non-UUID password was not hashed to UUIDv5")
	}

	// A valid UUID is used verbatim, not re-hashed.
	const valid = "b831381d-6324-4d53-ad4f-8cda48b30811"
	verbatim, hashed := build(valid).key, build(common.StringToUUID5(valid)).key
	if bytes.Equal(verbatim, hashed) {
		t.Fatal("a valid UUID password was treated as a plain secret")
	}
}
