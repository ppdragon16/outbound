package dialer_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	_ "github.com/daeuniverse/outbound/dialer/anytls"
	_ "github.com/daeuniverse/outbound/dialer/http"
	_ "github.com/daeuniverse/outbound/dialer/hysteria2"
	_ "github.com/daeuniverse/outbound/dialer/masque"
	_ "github.com/daeuniverse/outbound/dialer/shadowsocks"
	_ "github.com/daeuniverse/outbound/dialer/trojan"
	_ "github.com/daeuniverse/outbound/dialer/tuic"
	_ "github.com/daeuniverse/outbound/dialer/v2ray"
	"github.com/daeuniverse/outbound/netproxy"
	_ "github.com/daeuniverse/outbound/protocol/anytls"
	"github.com/daeuniverse/outbound/protocol/direct"
	_ "github.com/daeuniverse/outbound/protocol/hysteria2"
	_ "github.com/daeuniverse/outbound/protocol/juicity"
	_ "github.com/daeuniverse/outbound/protocol/shadowsocks"
	_ "github.com/daeuniverse/outbound/protocol/trojanc"
	_ "github.com/daeuniverse/outbound/protocol/tuic"
	_ "github.com/daeuniverse/outbound/protocol/vless"
	_ "github.com/daeuniverse/outbound/transport/shadowtls"
)

func writeTempSelfSignedCert(t *testing.T) (caPath, certPath, keyPath, pinHex string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test"},
		DNSNames:              []string{"backend.internal"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caPath = filepath.Join(dir, "ca.pem")
	certPath = filepath.Join(dir, "client.pem")
	keyPath = filepath.Join(dir, "client.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(caPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	pinHex = hex.EncodeToString(sum[:])
	return caPath, certPath, keyPath, pinHex
}

func TestNewFromLinkOverridesAllProtocols(t *testing.T) {
	caPath, certPath, keyPath, pinHex := writeTempSelfSignedCert(t)
	qs := "ca_path=" + caPath +
		"&pin_sha256=" + pinHex +
		"&client_cert_path=" + certPath +
		"&client_key_path=" + keyPath +
		"&name_cert_verify=backend.internal" +
		"&utls_imitate=firefox_120&tls_fragment=true" +
		"&bind_interface=lo&ip_version=ipv4_only&domain_resolver=1.1.1.1"

	links := []string{
		"vless://11111111-1111-1111-1111-111111111111@127.0.0.1:443?security=tls&sni=front.example&" + qs + "#vl",
		"trojan://pass@127.0.0.1:443?sni=front.example&" + qs + "#tr",
		"anytls://pass@127.0.0.1:443?sni=front.example&" + qs + "#an",
		"https://u:p@127.0.0.1:443?sni=front.example&" + qs + "#ht",
		"hysteria2://pass@127.0.0.1:20000-20010?sni=front.example&" + qs + "#hy2",
		"tuic://11111111-1111-1111-1111-111111111111:pass@127.0.0.1:443?sni=front.example&" + qs + "#tu",
		"masque://127.0.0.1:443?sni=front.example&" + qs + "#mq",
		"shadowtls://pass@127.0.0.1:443?version=3&sni=front.example&" + qs + "#st",
		"ss://YWVzLTEyOC1nY206cGFzcw@127.0.0.1:8388?plugin=shadow-tls;version=3;password=pass;host=front.example&" + qs + "#ss",
	}

	opt := &dialer.ExtraOption{TlsFragment: false}
	for _, link := range links {
		ds, prop, err := dialer.NewFromLink(link)
		if err != nil {
			t.Fatalf("NewFromLink(%s): %v", link, err)
		}
		if !strings.Contains(prop.Link, "pin_sha256=") || !strings.Contains(prop.Link, "bind_interface=lo") {
			t.Fatalf("Property.Link missing override canonical key for %s: %s", prop.Name, prop.Link)
		}
		d, err := ds[0].Dialer(opt, direct.Direct)
		if err != nil {
			t.Fatalf("Dialer(%s): %v", prop.Name, err)
		}
		_ = d.Disconnect()
	}

	// Plain link without overrides must NOT alter Property.Link.
	_, plainProp, err := dialer.NewFromLink("trojan://pass@127.0.0.1:443?sni=example.com#plain")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plainProp.Link, "|") {
		t.Fatalf("plain link unexpectedly gained override key: %s", plainProp.Link)
	}

	// Chained non-direct parent dialer must NOT be replaced by per-node direct overrides.
	ds, _, err := dialer.NewFromLink("trojan://pass@127.0.0.1:443?bind_interface=eth9&ip_version=ipv4_only#chained")
	if err != nil {
		t.Fatal(err)
	}
	customParent := &markerParent{}
	d, err := ds[0].Dialer(opt, customParent)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = d.DialContext(context.Background(), "tcp", "1.1.1.1:80")
	if !customParent.dialed {
		t.Fatal("per-node direct overrides unexpectedly bypassed non-direct parentDialer")
	}
}

type markerParent struct {
	dialed bool
}

func (m *markerParent) Alive() bool       { return true }
func (m *markerParent) Connect() error    { return nil }
func (m *markerParent) Disconnect() error { return nil }
func (m *markerParent) DialContext(context.Context, string, string) (net.Conn, error) {
	m.dialed = true
	return nil, net.ErrClosed
}
func (m *markerParent) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

var _ netproxy.Dialer = (*markerParent)(nil)
