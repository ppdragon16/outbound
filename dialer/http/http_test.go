package http

import "testing"

func TestParseHTTPURLValidation(t *testing.T) {
	for _, bad := range []string{
		"http://",
		"https://",
		"http://user:pass@",
		"http://:8080",
		"http://example.com:0",
		"http://example.com:70000",
	} {
		if _, err := ParseHTTPURL(bad); err == nil {
			t.Fatalf("expected error for invalid HTTP proxy URL %q", bad)
		}
	}
	ok, err := ParseHTTPURL("https://proxy.example.com")
	if err != nil || ok.Server != "proxy.example.com" || ok.Port != 443 {
		t.Fatalf("ParseHTTPURL valid failed: (%+v, %v)", ok, err)
	}
}
