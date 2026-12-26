package hysteria2

import (
	"testing"
	"time"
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
