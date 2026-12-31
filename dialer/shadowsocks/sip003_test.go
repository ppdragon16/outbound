package shadowsocks

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/protocol/shadowsocks"
	_ "github.com/daeuniverse/outbound/protocol/shadowsocks_2022"
	"github.com/daeuniverse/outbound/protocol/uot"
	"github.com/daeuniverse/outbound/transport/mux"
	"github.com/daeuniverse/outbound/transport/smux"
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

	noMux := ParseSip003("v2ray-plugin;mode=websocket;host=example.com;path=/ws;mux=0")
	if !noMux.Opts.NoMux {
		t.Fatal("expected NoMux=true for mux=0")
	}
	if s2 := noMux.String(); !strings.Contains(s2, "mux=0") {
		t.Fatalf("String() = %q, want mux=0", s2)
	} else if again2 := ParseSip003(s2); again2.Opts != noMux.Opts {
		t.Fatalf("mux=0 round trip = %+v, want %+v", again2.Opts, noMux.Opts)
	}
}

func TestShadowsocksV2rayPluginMuxAndUnknownPlugin(t *testing.T) {
	// Default v2ray-plugin wraps parent dialer with *mux.Mux; mux=0 skips it.
	for _, tc := range []struct {
		plugin  string
		wantMux bool
	}{
		{"v2ray-plugin;mode=websocket;host=example.com;path=/ws", true},
		{"v2ray-plugin;mode=websocket;host=example.com;path=/ws;mux=0", false},
	} {
		ss := &Shadowsocks{
			Server:   "example.com",
			Port:     8388,
			Cipher:   "aes-128-gcm",
			Password: "pw",
			Plugin:   ParseSip003(tc.plugin),
		}
		d, err := ss.Dialer(nil, nil)
		if err != nil {
			t.Fatalf("%s: %v", tc.plugin, err)
		}
		ssd, ok := d.(*shadowsocks.Dialer)
		if !ok {
			t.Fatalf("%s: expected *shadowsocks.Dialer, got %T", tc.plugin, d)
		}
		_, hasMux := ssd.ParentDialer.(*mux.Mux)
		if hasMux != tc.wantMux {
			t.Fatalf("%s: hasMux = %v, want %v (parent=%T)", tc.plugin, hasMux, tc.wantMux, ssd.ParentDialer)
		}
	}

	unknown := &Shadowsocks{
		Server:   "example.com",
		Port:     8388,
		Cipher:   "aes-128-gcm",
		Password: "pw",
		Plugin:   ParseSip003("totally-unknown-plugin;foo=bar"),
	}
	if _, err := unknown.Dialer(nil, nil); err == nil {
		t.Fatal("expected error for unknown SIP003 plugin")
	}
}

func TestShadowsocksUoTAndNewCiphers(t *testing.T) {
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)
	pskB64 := base64.StdEncoding.EncodeToString(psk)

	for _, tc := range []struct {
		cipher string
		pw     string
	}{
		{"aes-192-gcm", "pw"},
		{"xchacha20-ietf-poly1305", "pw"},
		{"2022-blake3-chacha20-poly1305", pskB64},
	} {
		link := "ss://" + base64.RawURLEncoding.EncodeToString([]byte(tc.cipher+":"+tc.pw)) + "@example.com:8388?uot=1#n"
		ss, err := ParseSSURL(link)
		if err != nil {
			t.Fatalf("%s: %v", tc.cipher, err)
		}
		if !ss.UoT || !ss.UDP {
			t.Fatalf("%s: expected UoT=true and UDP=true", tc.cipher)
		}
		d, err := ss.Dialer(nil, nil)
		if err != nil {
			t.Fatalf("%s Dialer: %v", tc.cipher, err)
		}
		if _, ok := d.(*uot.Dialer); !ok {
			t.Fatalf("%s: expected *uot.Dialer wrapper, got %T", tc.cipher, d)
		}
		reparsed, err := ParseSSURL(ss.ExportToURL())
		if err != nil || !reparsed.UoT {
			t.Fatalf("%s: UoT round trip failed: %q err=%v", tc.cipher, ss.ExportToURL(), err)
		}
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

func TestSip003EscapingAllowInsecureAndSmuxPrecedence(t *testing.T) {
	// Escaped ';', '=', and '\\' round-trip cleanly through ParseSip003 / String.
	raw := `shadow-tls;host=cdn.example.com;password=a\;b\=c\\d;version=3`
	parsed := ParseSip003(raw)
	if parsed.Opts.Password != `a;b=c\d` || parsed.Opts.Version != "3" || parsed.Opts.Host != "cdn.example.com" {
		t.Fatalf("unexpected escaped parse: %+v", parsed)
	}
	roundTrip := ParseSip003(parsed.String())
	if roundTrip.Opts != parsed.Opts {
		t.Fatalf("escaped round-trip mismatch: got %+v want %+v (str=%q)", roundTrip.Opts, parsed.Opts, parsed.String())
	}

	// Non-shadow-tls (v2ray-plugin) preserves allowInsecure=1 on String() and propagates it to Dialer.
	vp := ParseSip003("v2ray-plugin;mode=websocket;host=example.com;path=/ws;tls;allowInsecure=1")
	if !vp.Opts.AllowInsecure {
		t.Fatal("expected AllowInsecure=true on v2ray-plugin")
	}
	if !strings.Contains(vp.String(), "allowInsecure=1") {
		t.Fatalf("v2ray-plugin String() dropped allowInsecure=1: %q", vp.String())
	}
	if reparsed := ParseSip003(vp.String()); !reparsed.Opts.AllowInsecure {
		t.Fatal("v2ray-plugin allowInsecure lost on round trip")
	}

	// When both smux and uot are set, smux takes precedence (not wrapped in uot.Dialer).
	ss := &Shadowsocks{
		Server:   "example.com",
		Port:     8388,
		Cipher:   "aes-128-gcm",
		Password: "pw",
		Smux:     dialer.SmuxOptions{Enabled: true},
		UoT:      true,
	}
	d, err := ss.Dialer(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.(*smux.Smux); !ok {
		t.Fatalf("expected *smux.Smux when both smux and uot are set, got %T", d)
	}
}
