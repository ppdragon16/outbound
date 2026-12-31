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

func TestShadowsocksRValidationAndUppercaseCipher(t *testing.T) {
	parsed, err := ParseSSRURL("ssr://1.2.3.4:8388:origin:AES-256-CFB:plain:cGFzcw")
	if err != nil {
		t.Fatalf("ParseSSRURL uppercase cipher: %v", err)
	}
	if parsed.Cipher != "aes-256-cfb" {
		t.Fatalf("Cipher = %q, want aes-256-cfb", parsed.Cipher)
	}
	for _, bad := range []string{
		"ssr://:8388:origin:aes-256-cfb:plain:cGFzcw",
		"ssr://1.2.3.4:0:origin:aes-256-cfb:plain:cGFzcw",
		"ssr://1.2.3.4:70000:origin:aes-256-cfb:plain:cGFzcw",
	} {
		if _, err := ParseSSRURL(bad); err == nil {
			t.Fatalf("expected error for invalid SSR URL %q", bad)
		}
	}
	badProto := &ShadowsocksR{Server: "1.2.3.4", Port: 8388, Password: "pw", Cipher: "aes-256-cfb", Proto: "no_such_proto", Obfs: "plain"}
	if _, err := badProto.Dialer(nil, nil); err == nil {
		t.Fatal("expected error for unsupported SSR proto")
	}
}
