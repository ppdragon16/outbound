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
