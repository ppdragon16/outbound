package trojan

import (
	"testing"

	"github.com/daeuniverse/outbound/dialer"
)

func TestTrojanMalformedSSEncryptionReturnsErrorNotPanic(t *testing.T) {
	tr := &Trojan{
		Server:     "127.0.0.1",
		Port:       443,
		Password:   "pw",
		Encryption: "ss;aes-128-gcm", // missing third field
	}
	if _, err := tr.Dialer(&dialer.ExtraOption{TlsImplementation: "tls"}, nil); err == nil {
		t.Fatal("expected error for malformed ss encryption string")
	}
}

func TestTrojanTypeValidationAndCaseInsensitiveGRPC(t *testing.T) {
	bad := &Trojan{Server: "127.0.0.1", Port: 443, Password: "pw", Type: "xhttp"}
	if _, err := bad.Dialer(&dialer.ExtraOption{TlsImplementation: "tls"}, nil); err == nil {
		t.Fatal("expected error for unknown trojan type=xhttp")
	}
	ws := &Trojan{Server: "127.0.0.1", Port: 443, Password: "pw", Type: "websocket"}
	if _, err := ws.Dialer(&dialer.ExtraOption{TlsImplementation: "tls"}, nil); err != nil {
		t.Fatalf("type=websocket should be accepted, got %v", err)
	}
	g, err := ParseTrojanURL("trojan://pw@example.com:443?type=GRPC&path=mygun")
	if err != nil {
		t.Fatal(err)
	}
	if g.ServiceName != "mygun" {
		t.Fatalf("type=GRPC ServiceName = %q, want mygun", g.ServiceName)
	}
}
