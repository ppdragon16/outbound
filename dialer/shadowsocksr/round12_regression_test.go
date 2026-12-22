package shadowsocksr

import (
	"strings"
	"testing"
)

func TestShadowsocksRExportToURLNoPaddingAndRoundTrip(t *testing.T) {
	// Choose inputs that trigger len%3 == 1 (two '=' under padded base64).
	s := &ShadowsocksR{
		Name:       "n",
		Server:     "1.2.3.4",
		Port:       8388,
		Password:   "a",
		Cipher:     "aes-256-cfb",
		Proto:      "origin",
		Obfs:       "plain",
		ProtoParam: "p",
		ObfsParam:  "o",
	}
	exported := s.ExportToURL()
	if strings.Contains(exported, "=") {
		t.Fatalf("ExportToURL contains base64 padding '=': %q", exported)
	}
	parsed, err := ParseSSRURL(exported)
	if err != nil {
		t.Fatalf("ParseSSRURL(%q) failed: %v", exported, err)
	}
	if parsed.Server != s.Server || parsed.Port != s.Port || parsed.Password != s.Password ||
		parsed.Name != s.Name || parsed.ProtoParam != s.ProtoParam || parsed.ObfsParam != s.ObfsParam {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", parsed, s)
	}
}
