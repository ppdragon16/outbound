package protocol

import "testing"

func TestParseAddrPortBytesValidation(t *testing.T) {
	invalid := []string{
		"1.2.3.4:",
		"1.2.3.4:65536",
		"1.2.3.4:99999",
		"256.1.1.1:53",
		"1.2.3.4.5:53",
		"1.2.3:53",
		"1.2.3.4..:53",
	}
	for _, s := range invalid {
		if ap, err := parseAddrPortBytes([]byte(s)); err == nil {
			t.Errorf("parseAddrPortBytes(%q) = %v, want error", s, ap)
		}
	}
	ap, err := parseAddrPortBytes([]byte("1.2.3.4:65535"))
	if err != nil || ap.String() != "1.2.3.4:65535" {
		t.Fatalf("valid ipv4 failed: (%v, %v)", ap, err)
	}
}
