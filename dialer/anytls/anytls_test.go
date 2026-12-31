package anytls

import (
	"testing"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/protocol/direct"
)

// TestParseAnytlsURLSessionAsConn pins the mode default: the session-as-conn
// fast path is on unless an explicit `mode=stream` opts back out.
func TestParseAnytlsURLSessionAsConn(t *testing.T) {
	cases := []struct {
		name string
		link string
		want bool
	}{
		{
			name: "no mode parameter defaults to conn path",
			link: "anytls://testpass@example.com:8443/?sni=example.com&insecure=1",
			want: true,
		},
		{
			name: "explicit mode=conn",
			link: "anytls://testpass@example.com:8443/?mode=conn&sni=example.com",
			want: true,
		},
		{
			name: "explicit mode=stream",
			link: "anytls://testpass@example.com:8443/?mode=stream&sni=example.com",
			want: false,
		},
		{
			name: "unknown mode value behaves like the default (conn)",
			link: "anytls://testpass@example.com:8443/?mode=typo&sni=example.com",
			want: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, err := parseAnytlsURL(c.link)
			if err != nil {
				t.Fatal(err)
			}
			if s.SessionAsConn != c.want {
				t.Fatalf("SessionAsConn = %v, want %v", s.SessionAsConn, c.want)
			}
		})
	}
}

func TestParseAnytlsURLFingerprintAndDialer(t *testing.T) {
	s, err := parseAnytlsURL("anytls://testpass@example.com:8443/?sni=example.com&fp=chrome_133")
	if err != nil {
		t.Fatalf("parseAnytlsURL: %v", err)
	}
	if s.Fingerprint != "chrome_133" {
		t.Fatalf("Fingerprint = %q, want chrome_133", s.Fingerprint)
	}
	d, err := s.Dialer(&dialer.ExtraOption{
		TlsFragment:         true,
		TlsFragmentLength:   "10-20",
		TlsFragmentInterval: "1-2",
	}, direct.Direct)
	if err != nil {
		t.Fatalf("Dialer: %v", err)
	}
	_ = d.Disconnect()

	// Unknown fp must fail cleanly in protocol/anytls.NewDialer.
	bad, err := parseAnytlsURL("anytls://testpass@example.com:8443/?sni=example.com&fp=no_such_fp")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bad.Dialer(&dialer.ExtraOption{}, nil); err == nil {
		t.Fatal("expected error for unknown fp")
	}
}

func TestParseAnytlsURLEmptyHost(t *testing.T) {
	if _, err := parseAnytlsURL("anytls://pass@/?sni=example.com"); err == nil {
		t.Fatal("expected error for empty anytls host")
	}
}
