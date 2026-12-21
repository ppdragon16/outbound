package ws

import (
	"reflect"
	"testing"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/protocol/direct"
)

func TestWsSetsStdlibTLSNextProtosWhenUTLSDisabled(t *testing.T) {
	cfg := &WsConfig{
		Scheme: "wss",
		Host:   "example.com:443",
		Path:   "/ws",
		Sni:    "example.com",
		Alpn:   "http/1.1,h2",
	}
	d, err := cfg.Dialer(&dialer.ExtraOption{}, direct.Direct)
	if err != nil {
		t.Fatal(err)
	}
	w := d.(*Ws)
	if w.utlsEnabled {
		t.Fatal("expected utlsEnabled == false")
	}
	want := []string{"http/1.1", "h2"}
	if !reflect.DeepEqual(w.tlsClientConfig.NextProtos, want) {
		t.Fatalf("tlsClientConfig.NextProtos = %v, want %v", w.tlsClientConfig.NextProtos, want)
	}
}
