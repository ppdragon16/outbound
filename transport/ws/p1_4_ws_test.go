package ws

import (
	"testing"

	"github.com/daeuniverse/outbound/common/tlscert"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/protocol/direct"
)

func TestWSSUTLSVerifyNameAndPlainWSIgnoresTLSOpts(t *testing.T) {
	// Critical regression: wss + uTLS + VerifyName must keep VerifyPeerCertificate
	// non-nil on ws.utlsConfig (never silently inherit flipped InsecureSkipVerify).
	wssCfg := &WsConfig{
		Scheme: "wss",
		Host:   "127.0.0.1:443",
		Path:   "/ws",
		Sni:    "front.example",
	}
	opt := &dialer.ExtraOption{
		TlsImplementation: "utls",
		UtlsImitate:       "chrome_120",
		TLS:               tlscert.Options{VerifyName: "backend.internal"},
	}
	d, err := wssCfg.Dialer(opt, direct.Direct)
	if err != nil {
		t.Fatalf("wss Dialer: %v", err)
	}
	wsD := d.(*Ws)
	if wsD.utlsConfig == nil {
		t.Fatal("expected utlsConfig initialized")
	}
	if wsD.utlsConfig.VerifyPeerCertificate == nil {
		t.Fatal("ws.utlsConfig lost VerifyPeerCertificate with VerifyName (silent TLS bypass)")
	}
	if wsD.tlsClientConfig.VerifyPeerCertificate == nil {
		t.Fatal("ws.tlsClientConfig lost VerifyPeerCertificate with VerifyName")
	}

	// Plain ws:// must NOT fail or load ca_path.
	wsCfg := &WsConfig{
		Scheme: "ws",
		Host:   "127.0.0.1:80",
		Path:   "/ws",
	}
	plainOpt := &dialer.ExtraOption{
		TLS: tlscert.Options{CAPath: "/nonexistent/ca.pem"},
	}
	if _, err := wsCfg.Dialer(plainOpt, direct.Direct); err != nil {
		t.Fatalf("plain ws:// unexpectedly loaded TLS opts: %v", err)
	}
}
