package hysteria2

import (
	"testing"

	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/direct"
	utls "github.com/refraction-networking/utls"
)

// TestParseServerAddrString pins the address forms a proxy link may carry and
// the malformed ones that used to be passed on as a "host" (an empty name, a
// lone bracket pair, or a port of 0 dialled nothing and failed much later).
func TestParseServerAddrString(t *testing.T) {
	for _, tt := range []struct {
		in        string
		host      string
		port      string
		wantError bool
	}{
		{in: "example.com:8443", host: "example.com", port: "8443"},
		{in: "example.com", host: "example.com", port: "443"},
		{in: "1.2.3.4:443", host: "1.2.3.4", port: "443"},
		{in: "[2001:db8::1]", host: "2001:db8::1", port: "443"},
		{in: "[2001:db8::1]:8443", host: "2001:db8::1", port: "8443"},
		{in: "example.com:20000-30000", host: "example.com", port: "20000-30000"},
		{in: "1.2.3.4:443,8443", host: "1.2.3.4", port: "443,8443"},
		{in: "[2001:db8::1]:20000-30000,40000", host: "2001:db8::1", port: "20000-30000,40000"},
		{in: "", wantError: true},
		{in: "example.com:0", wantError: true},
		{in: "example.com:", wantError: true},
		{in: ":443", wantError: true},
		{in: ":20000-30000", wantError: true},
		{in: "example.com:20000-bad", wantError: true},
		{in: "[]", wantError: true},
		{in: "[1.2.3.4]", host: "1.2.3.4", port: "443"}, // tolerated: trims to an IPv4 literal
		{in: "not:an:address", wantError: true},
	} {
		host, port, err := parseServerAddrString(tt.in)
		if tt.wantError {
			if err == nil {
				t.Fatalf("parseServerAddrString(%q) = %q, %q, nil; want error", tt.in, host, port)
			}
			continue
		}
		if err != nil || host != tt.host || port != tt.port {
			t.Fatalf("parseServerAddrString(%q) = %q, %q, %v; want %q, %q", tt.in, host, port, err, tt.host, tt.port)
		}
	}
}

// TestNewDialerPortHoppingAndSNI verifies that NewDialer accepts port-hopping
// server addresses and wires header.SNI into TLSConfig.ServerName when
// header.TlsConfig.ServerName is empty.
func TestNewDialerPortHoppingAndSNI(t *testing.T) {
	d, err := NewDialer(direct.Direct, protocol.Header{
		ProxyAddress: "127.0.0.1:20000-20010",
		SNI:          "sni.example.com",
		TlsConfig:    &utls.Config{},
		User:         "pass",
	})
	if err != nil {
		t.Fatalf("NewDialer with port hopping & SNI failed: %v", err)
	}
	hy := d.(*Dialer)
	if got := hy.Client.TLSServerName(); got != "sni.example.com" {
		t.Fatalf("TLSConfig.ServerName = %q, want %q", got, "sni.example.com")
	}

	d2, err := NewDialer(direct.Direct, protocol.Header{
		ProxyAddress: "127.0.0.1:443",
		TlsConfig:    &utls.Config{},
		User:         "pass",
	})
	if err != nil {
		t.Fatalf("NewDialer without SNI failed: %v", err)
	}
	if got := d2.(*Dialer).Client.TLSServerName(); got != "127.0.0.1" {
		t.Fatalf("default TLSConfig.ServerName = %q, want %q", got, "127.0.0.1")
	}
}
