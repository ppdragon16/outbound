package hysteria2

import (
	"reflect"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	protohy2 "github.com/daeuniverse/outbound/protocol/hysteria2"
)

func TestHysteria2URLQuicV2(t *testing.T) {
	parsed, err := ParseHysteria2URL("hysteria2://pass@example.com:443?quic_version=2")
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.QuicV2 {
		t.Fatal("quic_version=2 must enable QUIC v2")
	}
	exported := parsed.ExportToURL()
	reparsed, err := ParseHysteria2URL(exported)
	if err != nil {
		t.Fatal(err)
	}
	if !reparsed.QuicV2 {
		t.Fatalf("round trip lost quic_version: %q", exported)
	}

	off, err := ParseHysteria2URL("hysteria2://pass@example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if off.QuicV2 {
		t.Fatal("QUIC v2 must be opt-in")
	}
}

func TestHysteria2URLMaxRx(t *testing.T) {
	// maxRx alone must be usable for window sizing (maxTx only enables
	// Brutal), and unit-suffixed values are accepted.
	parsed, err := ParseHysteria2URL("hysteria2://pass@example.com:443?maxRx=500mbps")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.MaxRx != 62500000 {
		t.Fatalf("MaxRx = %d, want 62500000", parsed.MaxRx)
	}
	if parsed.MaxTx != 0 {
		t.Fatalf("MaxTx = %d, want 0", parsed.MaxTx)
	}
	if _, err := ParseHysteria2URL("hysteria2://pass@example.com:443?maxRx=abc"); err == nil {
		t.Fatal("malformed maxRx must be rejected")
	}
}

func TestHysteria2URLRTT(t *testing.T) {
	parsed, err := ParseHysteria2URL("hysteria2://pass@example.com:443?maxRx=500mbps&rtt=300ms")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.RTT != 300*time.Millisecond {
		t.Fatalf("RTT = %v, want 300ms", parsed.RTT)
	}
	reparsed, err := ParseHysteria2URL(parsed.ExportToURL())
	if err != nil {
		t.Fatal(err)
	}
	if reparsed.RTT != parsed.RTT {
		t.Fatalf("round trip lost rtt: %q", parsed.ExportToURL())
	}
}

func TestHysteria2URLPortHopping(t *testing.T) {
	cases := []struct {
		link       string
		wantServer string
		wantUser   string
		wantPass   string
		wantSNI    string
		wantName   string
	}{
		{
			link:       "hysteria2://pass@1.2.3.4:10000-20000,30000/?sni=example.com#hop4",
			wantServer: "1.2.3.4:10000-20000,30000",
			wantUser:   "pass",
			wantSNI:    "example.com",
			wantName:   "hop4",
		},
		{
			link:       "hy2://user:p%40ss@[2001:db8::1]:1000-2000,3000?sni=v6.example.com#hop6",
			wantServer: "[2001:db8::1]:1000-2000,3000",
			wantUser:   "user",
			wantPass:   "p@ss",
			wantSNI:    "v6.example.com",
			wantName:   "hop6",
		},
		{
			link:       "hysteria2://pass@[fe80::1%25eth0]:1000-2000?sni=zone.example.com#hopzone",
			wantServer: "[fe80::1%eth0]:1000-2000",
			wantUser:   "pass",
			wantSNI:    "zone.example.com",
			wantName:   "hopzone",
		},
	}
	for _, tc := range cases {
		parsed, err := ParseHysteria2URL(tc.link)
		if err != nil {
			t.Fatalf("ParseHysteria2URL(%q): %v", tc.link, err)
		}
		if parsed.Server != tc.wantServer || parsed.User != tc.wantUser || parsed.Password != tc.wantPass || parsed.Sni != tc.wantSNI || parsed.Name != tc.wantName {
			t.Fatalf("parsed(%q) = %+v", tc.link, parsed)
		}
		exported := parsed.ExportToURL()
		reparsed, err := ParseHysteria2URL(exported)
		if err != nil {
			t.Fatalf("reparse(%q): %v", exported, err)
		}
		if reparsed.Server != tc.wantServer || reparsed.User != tc.wantUser || reparsed.Password != tc.wantPass || reparsed.Sni != tc.wantSNI || reparsed.Name != tc.wantName {
			t.Fatalf("round-trip(%q) = %+v", exported, reparsed)
		}
	}
	if _, err := ParseHysteria2URL("hysteria2://pass@1.2.3.4:abc"); err == nil {
		t.Fatal("malformed non-numeric port must be rejected")
	}
}

func TestHysteria2AllowInsecureAlpnAndHopInterval(t *testing.T) {
	for _, alias := range []string{"insecure=1", "allowInsecure=1", "allow_insecure=1", "skipVerify=1"} {
		p, err := ParseHysteria2URL("hysteria2://pass@example.com:443?" + alias)
		if err != nil {
			t.Fatalf("%s: %v", alias, err)
		}
		if !p.Insecure {
			t.Fatalf("%s: expected Insecure=true", alias)
		}
	}
	p, err := ParseHysteria2URL("hysteria2://pass@example.com:443?alpn=h3,h3-29&hop_interval=30")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Alpn) != 2 || p.Alpn[0] != "h3" || p.Alpn[1] != "h3-29" {
		t.Fatalf("Alpn = %v, want [h3 h3-29]", p.Alpn)
	}
	if p.HopInterval != 30*time.Second {
		t.Fatalf("HopInterval = %v, want 30s", p.HopInterval)
	}
	reparsed, err := ParseHysteria2URL(p.ExportToURL())
	if err != nil {
		t.Fatal(err)
	}
	if reparsed.HopInterval != 30*time.Second || len(reparsed.Alpn) != 2 {
		t.Fatalf("round trip failed: %+v (%q)", reparsed, p.ExportToURL())
	}
	pDur, err := ParseHysteria2URL("hysteria2://pass@example.com:443?hop-interval=15s")
	if err != nil || pDur.HopInterval != 15*time.Second {
		t.Fatalf("hop-interval=15s: got (%v, %v)", pDur, err)
	}
	for _, bad := range []string{"hop_interval=0", "hop_interval=-5s", "hop_interval=abc"} {
		if _, err := ParseHysteria2URL("hysteria2://pass@example.com:443?" + bad); err == nil {
			t.Fatalf("%s: expected error", bad)
		}
	}

	// Verify Dialer passes alpn into TLSConfig.NextProtos and hop_interval
	// overrides ExtraOption.UDPHopInterval (with fallback when unset).
	var gotHeader protocol.Header
	protocol.Register("hysteria2", func(_ netproxy.Dialer, h protocol.Header) (netproxy.Dialer, error) {
		gotHeader = h
		return nil, nil
	})
	defer protocol.Register("hysteria2", protohy2.NewDialer)

	opt := &dialer.ExtraOption{UDPHopInterval: 45 * time.Second}
	if _, err := p.Dialer(opt, nil); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotHeader.TlsConfig.NextProtos, []string{"h3", "h3-29"}) {
		t.Fatalf("NextProtos = %v, want [h3 h3-29]", gotHeader.TlsConfig.NextProtos)
	}
	f1 := gotHeader.Feature1.(*protohy2.Feature1)
	if f1.UDPHopInterval != 30*time.Second {
		t.Fatalf("UDPHopInterval = %v, want 30s (override)", f1.UDPHopInterval)
	}

	pDefault, err := ParseHysteria2URL("hysteria2://pass@example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pDefault.Dialer(opt, nil); err != nil {
		t.Fatal(err)
	}
	f1Default := gotHeader.Feature1.(*protohy2.Feature1)
	if f1Default.UDPHopInterval != 45*time.Second {
		t.Fatalf("UDPHopInterval = %v, want 45s (fallback)", f1Default.UDPHopInterval)
	}
}
