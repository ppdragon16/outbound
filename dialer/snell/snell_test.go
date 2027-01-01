package snell

import (
	"errors"
	"strings"
	"testing"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/protocol/direct"
	snellproto "github.com/daeuniverse/outbound/protocol/snell"
)

func TestParseSnellURLAndRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		link string
		want func(*testing.T, *Snell)
	}{
		{
			name: "v4 default",
			link: "snell://mypsk@1.2.3.4:8388#node-v4",
			want: func(t *testing.T, s *Snell) {
				if s.Version != 4 || s.PSK != "mypsk" || s.Server != "1.2.3.4" || s.Port != 8388 || s.Name != "node-v4" {
					t.Fatalf("unexpected v4 parse: %+v", s)
				}
			},
		},
		{
			name: "v5 normalized to v4 with http obfs",
			link: "snell://psk@example.com:443?version=5&obfs=http&obfs_host=example.org&obfs_uri=/ws&reuse=1#v5",
			want: func(t *testing.T, s *Snell) {
				if s.Version != 4 || !s.Reuse || s.ObfsMode != "http" || s.ObfsHost != "example.org" || s.ObfsURI != "/ws" {
					t.Fatalf("unexpected v5 parse: %+v", s)
				}
			},
		},
		{
			name: "v4 tls obfs default host",
			link: "snell://psk@example.com:443?obfs=tls",
			want: func(t *testing.T, s *Snell) {
				if s.ObfsMode != "tls" || s.ObfsHost != "cloudfront.net" {
					t.Fatalf("unexpected tls obfs: %+v", s)
				}
			},
		},
		{
			name: "v6 shaped with userkey and ipv6 host",
			link: "snell://strong-secret-psk@[2001:db8::1]:9443?version=6&userkey=u1&reuse=true&max_idle=4#v6",
			want: func(t *testing.T, s *Snell) {
				if s.Version != 6 || s.Mode != "" || s.UserKey != "u1" || !s.Reuse || s.MaxIdle != 4 || s.Server != "2001:db8::1" || s.Port != 9443 {
					t.Fatalf("unexpected v6 parse: %+v", s)
				}
			},
		},
		{
			name: "v6 unsafe-raw with shadow-tls",
			link: "snell://strong-secret-psk@example.com:443?version=6&mode=unsafe-raw&stls=3&stlspass=spw&stlsni=www.bing.com&stlsstrict=1&fp=chrome&alpn=h2,http/1.1&allowInsecure=1#v6-stls",
			want: func(t *testing.T, s *Snell) {
				if s.Version != 6 || s.Mode != "unsafe-raw" || s.Stls != "3" || s.StlsPass != "spw" || s.StlsSni != "www.bing.com" || !s.StlsStrict || s.Fingerprint != "chrome" || !s.AllowInsecure {
					t.Fatalf("unexpected v6+stls parse: %+v", s)
				}
				if strings.Join(s.ALPN, ",") != "h2,http/1.1" {
					t.Fatalf("unexpected alpn: %v", s.ALPN)
				}
			},
		},
		{
			name: "psk in query",
			link: "snell://127.0.0.1:8388?psk=qpsk&version=4",
			want: func(t *testing.T, s *Snell) {
				if s.PSK != "qpsk" {
					t.Fatalf("got psk %q", s.PSK)
				}
			},
		},
		{
			name: "percent-encoded psk and userkey",
			link: "snell://my%3Apsk%2B1%2F2-secret@127.0.0.1:8388?version=6&userkey=u%3A1%2B2#enc",
			want: func(t *testing.T, s *Snell) {
				if s.PSK != "my:psk+1/2-secret" || s.UserKey != "u:1+2" {
					t.Fatalf("unexpected decoded creds: psk=%q userkey=%q", s.PSK, s.UserKey)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := ParseSnellURL(tc.link)
			if err != nil {
				t.Fatalf("ParseSnellURL error: %v", err)
			}
			tc.want(t, s)

			exported := s.ExportToURL()
			s2, err := ParseSnellURL(exported)
			if err != nil {
				t.Fatalf("round-trip parse %q failed: %v", exported, err)
			}
			if s2.Version != s.Version || s2.PSK != s.PSK || s2.Mode != s.Mode || s2.UserKey != s.UserKey || s2.Reuse != s.Reuse || s2.MaxIdle != s.MaxIdle || s2.ObfsMode != s.ObfsMode || s2.Stls != s.Stls {
				t.Fatalf("round-trip mismatch: %+v vs %+v", s, s2)
			}

			// Verify Dialer construction succeeds.
			parent := direct.NewDirectDialer(direct.Option{})
			d, err := s.Dialer(&dialer.ExtraOption{}, parent)
			if err != nil {
				t.Fatalf("Dialer() failed: %v", err)
			}
			_ = d.Disconnect()
		})
	}
}

func TestParseSnellURLInvalid(t *testing.T) {
	invalids := []string{
		"vmess://psk@1.2.3.4:8388",
		"snell://:8388",
		"snell://psk@1.2.3.4:0",
		"snell://1.2.3.4:8388",
		"snell://psk@1.2.3.4:8388?version=3",
		"snell://short@1.2.3.4:8388?version=6",
		"snell://psk@1.2.3.4:8388?version=4&mode=unshaped",
		"snell://strong-secret-psk@1.2.3.4:8388?version=6&mode=bogus",
		"snell://strong-secret-psk@1.2.3.4:8388?version=6&obfs=http",
		"snell://psk@1.2.3.4:8388?version=4&obfs=quic",
		"snell://psk@1.2.3.4:8388?version=4&obfs=http&stls=3&stlspass=p",
		"snell://foo:bar@1.2.3.4:8388?version=4",
		"snell://psk@1.2.3.4:8388?userkey=" + strings.Repeat("a", snellproto.MaxClientIDLen+1),
		"snell://psk@1.2.3.4:8388?reuse=1&max_idle=-1",
		"snell://psk@1.2.3.4:8388?reuse=1&max_idle=abc",
		"snell://psk@1.2.3.4:8388?reuse=1&max_idle=1025",
		"snell://psk@1.2.3.4:8388?reuse=1&max_idle=%2B2",
	}
	for _, raw := range invalids {
		if _, err := ParseSnellURL(raw); !errors.Is(err, dialer.InvalidParameterErr) {
			t.Errorf("ParseSnellURL(%q) err = %v, want InvalidParameterErr", raw, err)
		}
	}
}

func TestSnellNodeOverridesNotSkipped(t *testing.T) {
	link := "snell://strong-secret-psk@1.2.3.4:443?version=6&stls=3&stlspass=pw&utls_imitate=chrome&tls_fragment=true"
	o, err := dialer.ParseNodeOverridesFromLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if o.UtlsImitate != "chrome" || o.TlsFragment == nil || !*o.TlsFragment {
		t.Fatalf("unexpected overrides: %+v", o)
	}
	ds, prop, err := dialer.NewFromLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) != 1 || prop.Protocol != "snell" {
		t.Fatalf("unexpected NewFromLink result: len=%d proto=%q", len(ds), prop.Protocol)
	}
	parent := direct.NewDirectDialer(direct.Option{})
	d, err := ds[0].Dialer(&dialer.ExtraOption{}, parent)
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Disconnect()
}
