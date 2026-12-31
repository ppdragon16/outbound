package juicity

import (
	"testing"
	"time"
)

func TestJuicityURLQuicV2(t *testing.T) {
	parsed, err := ParseJuicityURL("juicity://uuid:pass@example.com:443?quic_version=2")
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.QuicV2 {
		t.Fatal("quic_version=2 must enable QUIC v2")
	}
	exported := parsed.ExportToURL()
	reparsed, err := ParseJuicityURL(exported)
	if err != nil {
		t.Fatal(err)
	}
	if !reparsed.QuicV2 {
		t.Fatalf("round trip lost quic_version: %q", exported)
	}

	off, err := ParseJuicityURL("juicity://uuid:pass@example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if off.QuicV2 {
		t.Fatal("QUIC v2 must be opt-in")
	}
}

func TestJuicityURLMaxRx(t *testing.T) {
	parsed, err := ParseJuicityURL("juicity://uuid:pass@example.com:443?maxRx=500mbps")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.MaxRx != 62500000 {
		t.Fatalf("MaxRx = %d, want 62500000", parsed.MaxRx)
	}
	reparsed, err := ParseJuicityURL(parsed.ExportToURL())
	if err != nil {
		t.Fatal(err)
	}
	if reparsed.MaxRx != parsed.MaxRx {
		t.Fatalf("round trip lost maxRx: %q", parsed.ExportToURL())
	}
	if _, err := ParseJuicityURL("juicity://uuid:pass@example.com:443?maxRx=abc"); err == nil {
		t.Fatal("malformed maxRx must be rejected")
	}
}

func TestJuicityURLRTT(t *testing.T) {
	parsed, err := ParseJuicityURL("juicity://uuid:pass@example.com:443?maxRx=500mbps&rtt=300ms")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.RTT != 300*time.Millisecond {
		t.Fatalf("RTT = %v, want 300ms", parsed.RTT)
	}
	reparsed, err := ParseJuicityURL(parsed.ExportToURL())
	if err != nil {
		t.Fatal(err)
	}
	if reparsed.RTT != parsed.RTT {
		t.Fatalf("round trip lost rtt: %q", parsed.ExportToURL())
	}
}

func TestJuicityURLCwnd(t *testing.T) {
	parsed, err := ParseJuicityURL("juicity://uuid:pass@example.com:443?congestion_control=brutal&cwnd=80000000")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Cwnd != 80000000 {
		t.Fatalf("Cwnd = %d, want 80000000", parsed.Cwnd)
	}
	reparsed, err := ParseJuicityURL(parsed.ExportToURL())
	if err != nil {
		t.Fatal(err)
	}
	if reparsed.Cwnd != 80000000 {
		t.Fatalf("round trip lost cwnd: %q", parsed.ExportToURL())
	}
}
