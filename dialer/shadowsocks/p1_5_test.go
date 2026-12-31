package shadowsocks

import (
	"encoding/base64"
	"testing"

	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/transport/smux"
)

func TestShadowsocksSmuxOptionsRoundTripAndDialer(t *testing.T) {
	link := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:pw")) +
		"@example.com:8388?smux=yamux&smux_padding=1&mux_concurrency=12&smux_brutal=1&brutal_up=50&brutal_down=100mbps#ss-mux"
	ss, err := ParseSSURL(link)
	if err != nil {
		t.Fatal(err)
	}
	if !ss.Multiplex || !ss.Smux.Enabled || ss.Smux.Protocol != "yamux" || !ss.Smux.Padding || ss.Smux.Concurrency != 12 || !ss.Smux.Brutal {
		t.Fatalf("unexpected SS smux fields: multiplex=%v smux=%+v", ss.Multiplex, ss.Smux)
	}
	reparsed, err := ParseSSURL(ss.ExportToURL())
	if err != nil || reparsed.Smux != ss.Smux {
		t.Fatalf("round-trip mismatch: %+v err=%v", reparsed, err)
	}
	d, err := ss.Dialer(nil, direct.Direct)
	if err != nil {
		t.Fatal(err)
	}
	sd, ok := d.(*smux.Smux)
	if !ok {
		t.Fatalf("expected *smux.Smux, got %T", d)
	}
	if sd.Protocol != "yamux" || !sd.Padding || sd.Concurrency != 12 || !sd.Brutal.Enabled {
		t.Fatalf("unexpected *smux.Smux config: %+v", sd)
	}

	// Legacy multiplex=1 still works.
	legacy, err := ParseSSURL("ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:pw")) + "@example.com:8388?multiplex=1")
	if err != nil || !legacy.Multiplex || !legacy.Smux.Enabled {
		t.Fatalf("legacy multiplex=1 failed: %+v err=%v", legacy, err)
	}
}
