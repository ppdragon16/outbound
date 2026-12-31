package v2ray

import (
	"testing"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/protocol/vless"
	"github.com/daeuniverse/outbound/transport/smux"
)

func TestV2RaySmuxOptionsRoundTripAndValidation(t *testing.T) {
	_ = vless.NewDialer
	orig := "vless://00000000-0000-0000-0000-000000000000@127.0.0.1:443?type=tcp&security=none&smux=h2mux&smux_padding=1&mux_concurrency=10&smux_brutal=1&brutal_up=40&brutal_down=80mbps#v-mux"
	v, err := ParseVlessURL(orig)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Smux || v.SmuxProtocol != "h2mux" || !v.SmuxPadding || v.MuxConcurrency != 10 || !v.SmuxBrutal {
		t.Fatalf("unexpected VLESS smux fields: %+v", v)
	}
	v2, err := ParseVlessURL(v.ExportToURL())
	if err != nil {
		t.Fatal(err)
	}
	if !v2.Smux || v2.SmuxProtocol != "h2mux" || !v2.SmuxPadding || v2.MuxConcurrency != 10 || !v2.SmuxBrutal ||
		v2.SmuxBrutalUp != "40" || v2.SmuxBrutalDown != "80mbps" {
		t.Fatalf("round-trip mismatch: %+v", v2)
	}
	d, err := v.Dialer(&dialer.ExtraOption{}, direct.Direct)
	if err != nil {
		t.Fatal(err)
	}
	sd, ok := d.(*smux.Smux)
	if !ok || sd.Protocol != "h2mux" || !sd.Padding || sd.Concurrency != 10 || !sd.Brutal.Enabled {
		t.Fatalf("unexpected *smux.Smux: %T %+v", d, d)
	}

	// Invalid smux_protocol / brutal_up must fail parse.
	if _, err := ParseVlessURL("vless://00000000-0000-0000-0000-000000000000@127.0.0.1:443?smux_protocol=bogus"); err == nil {
		t.Fatal("expected error for invalid smux_protocol")
	}
	if _, err := ParseVlessURL("vless://00000000-0000-0000-0000-000000000000@127.0.0.1:443?smux=1&brutal_up=notabw"); err == nil {
		t.Fatal("expected error for invalid brutal_up")
	}
	if _, err := ParseVlessURL("vless://00000000-0000-0000-0000-000000000000@127.0.0.1:443?smux=bogus"); err == nil {
		t.Fatal("expected error for invalid smux value")
	}
	if _, err := ParseVlessURL("vless://00000000-0000-0000-0000-000000000000@127.0.0.1:443?smux=1&smux_brutal=1"); err == nil {
		t.Fatal("expected error for smux_brutal=1 without up/down")
	}

	// Flow + smux conflict check preserved.
	v.Flow = "xtls-rprx-vision"
	if _, err := v.Dialer(&dialer.ExtraOption{}, direct.Direct); err == nil {
		t.Fatal("expected flow+smux conflict error")
	}
}
