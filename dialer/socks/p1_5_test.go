package socks

import (
	"testing"

	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/transport/smux"
)

func TestSocksSmuxOptionsRoundTripAndDialer(t *testing.T) {
	link := "socks5://user:pass@127.0.0.1:1080?smux=h2mux&smux_padding=1&mux_concurrency=6#s-mux"
	s, err := ParseSocksURL(link)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Smux.Enabled || s.Smux.Protocol != "h2mux" || !s.Smux.Padding || s.Smux.Concurrency != 6 {
		t.Fatalf("unexpected SOCKS smux options: %+v", s.Smux)
	}
	reparsed, err := ParseSocksURL(s.ExportToURL())
	if err != nil || reparsed.Smux != s.Smux {
		t.Fatalf("round-trip mismatch: %+v err=%v", reparsed, err)
	}
	d, err := s.Dialer(nil, direct.Direct)
	if err != nil {
		t.Fatal(err)
	}
	sd, ok := d.(*smux.Smux)
	if !ok || sd.Protocol != "h2mux" || !sd.Padding || sd.Concurrency != 6 {
		t.Fatalf("unexpected *smux.Smux: %T %+v", d, d)
	}
}
