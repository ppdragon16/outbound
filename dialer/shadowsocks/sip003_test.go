package shadowsocks

import (
	"strings"
	"testing"
)

// TestParseSip003OptsPath pins the leading-slash rule: a plugin path without
// one used to get a TRAILING slash appended ("ws" -> "ws/"), which reached the
// plugin as a single-segment path instead of "/ws".
func TestParseSip003OptsPath(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"path=ws", "/ws"},
		{"path=/ws", "/ws"},
		{"obfs-uri=", "/"},
		{"path=ws/echo", "/ws/echo"},
	} {
		if got := ParseSip003Opts(tt.in).Path; got != tt.want {
			t.Fatalf("ParseSip003Opts(%q).Path = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// TestSip003StringRoundTrip pins that every parsed option survives String():
// a lost "tls" silently downgraded a plugin link on export.
func TestSip003StringRoundTrip(t *testing.T) {
	const plugin = "v2ray-plugin;obfs=websocket;obfs-host=example.com;obfs-uri=/ws;tls"
	s := ParseSip003(plugin)
	got := s.String()
	if !strings.Contains(got, "tls") {
		t.Fatalf("String() = %q, want it to keep tls", got)
	}
	again := ParseSip003(got)
	if got, want := again.Opts, s.Opts; got != want {
		t.Fatalf("round trip options = %+v, want %+v", got, want)
	}
}

// TestExportToURLUsesRawBase64 pins the SIP002 userinfo encoding: trimming a
// single '=' from padded base64 left an invalid value whenever the padding was
// two characters long.
func TestExportToURLUsesRawBase64(t *testing.T) {
	s := &Shadowsocks{Cipher: "aes-128-gcm", Password: "pw", Server: "example.com", Port: 8388}
	link := s.ExportToURL()
	if strings.ContainsAny(link, "=") && !strings.Contains(link, "%3D") {
		t.Fatalf("exported link carries base64 padding: %q", link)
	}
	if strings.HasSuffix(link, "=") {
		t.Fatalf("exported link ends with padding: %q", link)
	}
}
