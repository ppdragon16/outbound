package tuic

import (
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

func TestTuicURLQuicV2(t *testing.T) {
	parsed, err := ParseTuicURL("tuic://uuid:pass@example.com:443?quic_version=2")
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.QuicV2 {
		t.Fatal("quic_version=2 must enable QUIC v2")
	}
	exported := parsed.ExportToURL()
	reparsed, err := ParseTuicURL(exported)
	if err != nil {
		t.Fatal(err)
	}
	if !reparsed.QuicV2 {
		t.Fatalf("round trip lost quic_version: %q", exported)
	}

	off, err := ParseTuicURL("tuic://uuid:pass@example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if off.QuicV2 {
		t.Fatal("QUIC v2 must be opt-in")
	}
}

func TestTuicURLRoundTripWithCwnd(t *testing.T) {
	cases := []struct {
		name     string
		link     string
		wantCwnd int
	}{
		{
			name:     "brutal with cwnd",
			link:     "tuic://uuid:pass@example.com:443?congestion_control=brutal&cwnd=80000000",
			wantCwnd: 80000000,
		},
		{
			name:     "no cwnd defaults to zero",
			link:     "tuic://uuid:pass@example.com:443?congestion_control=bbr",
			wantCwnd: 0,
		},
		{
			name:     "malformed cwnd degrades to zero",
			link:     "tuic://uuid:pass@example.com:443?congestion_control=brutal&cwnd=abc",
			wantCwnd: 0,
		},
		{
			name:     "negative cwnd degrades to zero",
			link:     "tuic://uuid:pass@example.com:443?congestion_control=brutal&cwnd=-5",
			wantCwnd: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseTuicURL(tc.link)
			if err != nil {
				t.Fatalf("ParseTuicURL: %v", err)
			}
			if parsed.Cwnd != tc.wantCwnd {
				t.Fatalf("Cwnd = %d, want %d", parsed.Cwnd, tc.wantCwnd)
			}

			// Export/parse round trip must preserve the cwnd value.
			reparsed, err := ParseTuicURL(parsed.ExportToURL())
			if err != nil {
				t.Fatalf("re-ParseTuicURL: %v", err)
			}
			if reparsed.Cwnd != tc.wantCwnd {
				t.Fatalf("round-trip Cwnd = %d, want %d", reparsed.Cwnd, tc.wantCwnd)
			}
			if reparsed.CongestionControl != parsed.CongestionControl {
				t.Fatalf("round-trip CongestionControl = %q, want %q",
					reparsed.CongestionControl, parsed.CongestionControl)
			}
		})
	}
}

func TestTuicURLZeroRTT(t *testing.T) {
	// zero_rtt_handshake is the sing-box spelling; the others are the shared
	// helper's aliases. All must reach the flag.
	for _, param := range []string{"zero_rtt", "zero_rtt_handshake", "zerortt", "0rtt"} {
		parsed, err := ParseTuicURL("tuic://uuid:pass@example.com:443?" + param + "=1")
		if err != nil {
			t.Fatal(err)
		}
		if !parsed.ZeroRTT {
			t.Fatalf("%s=1 must enable 0-RTT", param)
		}
	}
	parsed, err := ParseTuicURL("tuic://uuid:pass@example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.ZeroRTT {
		t.Fatal("0-RTT must be opt-in")
	}
}

func TestTuicURLMaxRx(t *testing.T) {
	// Plain bytes/s and unit-suffixed values both parse; the value survives a
	// round trip so the panel link keeps the per-link bandwidth.
	for _, tc := range []struct {
		link string
		want uint64
	}{
		{"tuic://uuid:pass@example.com:443?maxRx=62500000", 62500000},
		{"tuic://uuid:pass@example.com:443?maxRx=500mbps", 62500000},
		{"tuic://uuid:pass@example.com:443", 0},
	} {
		parsed, err := ParseTuicURL(tc.link)
		if err != nil {
			t.Fatalf("%s: %v", tc.link, err)
		}
		if parsed.MaxRx != tc.want {
			t.Fatalf("%s: MaxRx = %d, want %d", tc.link, parsed.MaxRx, tc.want)
		}
		reparsed, err := ParseTuicURL(parsed.ExportToURL())
		if err != nil {
			t.Fatalf("%s: reparse: %v", tc.link, err)
		}
		if reparsed.MaxRx != tc.want {
			t.Fatalf("%s: round trip lost maxRx: %q", tc.link, parsed.ExportToURL())
		}
	}
	if _, err := ParseTuicURL("tuic://uuid:pass@example.com:443?maxRx=abc"); err == nil {
		t.Fatal("malformed maxRx must be rejected")
	}

	withRTT, err := ParseTuicURL("tuic://uuid:pass@example.com:443?maxRx=500mbps&rtt=300ms")
	if err != nil {
		t.Fatal(err)
	}
	if withRTT.RTT != 300*time.Millisecond {
		t.Fatalf("RTT = %v, want 300ms", withRTT.RTT)
	}
	reparsedRTT, err := ParseTuicURL(withRTT.ExportToURL())
	if err != nil {
		t.Fatal(err)
	}
	if reparsedRTT.RTT != withRTT.RTT {
		t.Fatalf("round trip lost rtt: %q", withRTT.ExportToURL())
	}
}

func TestTuicURLUDPOverStreamAndQuicModeRoundTrip(t *testing.T) {
	parsed, err := ParseTuicURL("tuic://uuid:pass@example.com:443?udp_over_stream=1&udp_relay_mode=quic")
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.UDPOverStream || parsed.UdpRelayMode != "quic" {
		t.Fatalf("parsed = %+v", parsed)
	}
	reparsed, err := ParseTuicURL(parsed.ExportToURL())
	if err != nil {
		t.Fatal(err)
	}
	if !reparsed.UDPOverStream || reparsed.UdpRelayMode != "quic" {
		t.Fatalf("round trip = %+v (%q)", reparsed, parsed.ExportToURL())
	}
}

func TestTuicDisableSniHonoredInDialer(t *testing.T) {
	prev, hadPrev := protocol.Mapper["tuic"]
	t.Cleanup(func() {
		if hadPrev {
			protocol.Mapper["tuic"] = prev
		} else {
			delete(protocol.Mapper, "tuic")
		}
	})
	var gotHeader protocol.Header
	protocol.Register("tuic", func(parent netproxy.Dialer, h protocol.Header) (netproxy.Dialer, error) {
		gotHeader = h
		return parent, nil
	})
	parsed := &Tuic{
		Server:     "127.0.0.1",
		Port:       443,
		User:       "00000000-0000-0000-0000-000000000000",
		Password:   "pass",
		Sni:        "should-be-cleared.example",
		DisableSni: true,
		Protocol:   "tuic",
	}
	if _, err := parsed.Dialer(nil, nil); err != nil {
		t.Fatalf("Dialer() error: %v", err)
	}
	if gotHeader.TlsConfig == nil {
		t.Fatal("expected non-nil TlsConfig")
	}
	if gotHeader.TlsConfig.ServerName != "" {
		t.Fatalf("ServerName = %q, want empty when DisableSni=true", gotHeader.TlsConfig.ServerName)
	}
	if !gotHeader.TlsConfig.InsecureSkipVerify {
		t.Fatal("expected InsecureSkipVerify=true when DisableSni=true")
	}
}
