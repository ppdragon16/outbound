package socks

import (
	"testing"

	"github.com/daeuniverse/outbound/protocol/uot"
)

func TestSocksUoTParseRoundTripAndWrap(t *testing.T) {
	for _, alias := range []string{"uot=1", "udp_over_tcp=1", "udp-over-tcp=true"} {
		s, err := ParseSocksURL("socks5://user:pass@127.0.0.1:1080?" + alias)
		if err != nil {
			t.Fatalf("%s: %v", alias, err)
		}
		if !s.UoT {
			t.Fatalf("%s: expected UoT=true", alias)
		}
		d, err := s.Dialer(nil, nil)
		if err != nil {
			t.Fatalf("%s Dialer: %v", alias, err)
		}
		if _, ok := d.(*uot.Dialer); !ok {
			t.Fatalf("%s: expected *uot.Dialer, got %T", alias, d)
		}
		reparsed, err := ParseSocksURL(s.ExportToURL())
		if err != nil || !reparsed.UoT {
			t.Fatalf("%s round trip failed: %q err=%v", alias, s.ExportToURL(), err)
		}
	}
}
