package ws

import (
	"reflect"
	"testing"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/protocol/direct"
)

func TestWsSetsStdlibTLSNextProtosWhenUTLSDisabled(t *testing.T) {
	cases := []struct {
		alpn string
		want []string
	}{
		{alpn: "http/1.1,h2", want: []string{"http/1.1"}},
		{alpn: "h2,h3", want: []string{"http/1.1"}},
		{alpn: "http/1.1,custom-proto", want: []string{"http/1.1", "custom-proto"}},
	}
	for _, tc := range cases {
		cfg := &WsConfig{
			Scheme: "wss",
			Host:   "example.com:443",
			Path:   "/ws",
			Sni:    "example.com",
			Alpn:   tc.alpn,
		}
		d, err := cfg.Dialer(&dialer.ExtraOption{}, direct.Direct)
		if err != nil {
			t.Fatal(err)
		}
		w := d.(*Ws)
		if w.utlsEnabled {
			t.Fatal("expected utlsEnabled == false")
		}
		if !reflect.DeepEqual(w.tlsClientConfig.NextProtos, tc.want) {
			t.Fatalf("alpn=%q: tlsClientConfig.NextProtos = %v, want %v", tc.alpn, w.tlsClientConfig.NextProtos, tc.want)
		}
	}
}
