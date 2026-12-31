package shadowsocks

import (
	"encoding/base64"
	"testing"
)

func TestParseSip003WithoutOptsDoesNotPanic(t *testing.T) {
	got := ParseSip003("obfs-local")
	if got.Name != "simple-obfs" {
		t.Fatalf("ParseSip003 name = %q, want simple-obfs", got.Name)
	}
}

func TestParseSSURLLegacySpecialCharsInPassword(t *testing.T) {
	for _, pw := range []string{
		"a/b+c=d",
		"100%pass?foo#bar",
		"user@domain/pass%20test",
	} {
		raw := "2022-blake3-aes-128-gcm:" + pw + "@1.2.3.4:8388"
		link := "ss://" + base64.RawStdEncoding.EncodeToString([]byte(raw)) + "#test"
		got, err := ParseSSURL(link)
		if err != nil {
			t.Fatalf("ParseSSURL(%q): %v", pw, err)
		}
		if got.Password != pw || got.Server != "1.2.3.4" || got.Port != 8388 {
			t.Fatalf("got (%q, %q, %d), want (%q, 1.2.3.4, 8388)", got.Password, got.Server, got.Port, pw)
		}
	}
	// Query string containing @host:port must not hijack the server address.
	withPlugin := "ss://" + base64.RawStdEncoding.EncodeToString([]byte("aes-256-gcm:pw@1.2.3.4:8388/?plugin=obfs-local;obfs=http;obfs-host=foo@bar:80")) + "#p"
	got, err := ParseSSURL(withPlugin)
	if err != nil {
		t.Fatalf("ParseSSURL(plugin with @host:port): %v", err)
	}
	if got.Server != "1.2.3.4" || got.Port != 8388 || got.Password != "pw" || got.Plugin.Name != "simple-obfs" {
		t.Fatalf("plugin with @host:port misparsed: %+v", got)
	}
}
