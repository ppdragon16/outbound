package masque

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/http3"
	utls "github.com/refraction-networking/utls"
)

func makeMasqueECH(t *testing.T, configID byte, publicName string) (utls.EncryptedClientHelloKey, []byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.PublicKey().Bytes()
	var body []byte
	body = append(body, configID)
	body = binary.BigEndian.AppendUint16(body, 0x0020)
	body = binary.BigEndian.AppendUint16(body, uint16(len(pub)))
	body = append(body, pub...)
	body = binary.BigEndian.AppendUint16(body, 4)
	body = binary.BigEndian.AppendUint16(body, 0x0001)
	body = binary.BigEndian.AppendUint16(body, 0x0001)
	body = append(body, 64)
	body = append(body, byte(len(publicName)))
	body = append(body, publicName...)
	body = binary.BigEndian.AppendUint16(body, 0)

	var cfg []byte
	cfg = binary.BigEndian.AppendUint16(cfg, 0xfe0d)
	cfg = binary.BigEndian.AppendUint16(cfg, uint16(len(body)))
	cfg = append(cfg, body...)

	var list []byte
	list = binary.BigEndian.AppendUint16(list, uint16(len(cfg)))
	list = append(list, cfg...)

	return utls.EncryptedClientHelloKey{
		Config:      cfg,
		PrivateKey:  k.Bytes(),
		SendAsRetry: true,
	}, list
}

func makeMasqueECHCert(t *testing.T, dnsNames ...string) utls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return utls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type echInspectEarlyListener struct {
	*quic.EarlyListener
	innerSNI    string
	echAccepted *atomic.Int32
}

func (l *echInspectEarlyListener) Accept(ctx context.Context) (quic.EarlyConnection, error) {
	conn, err := l.EarlyListener.Accept(ctx)
	if err != nil {
		return nil, err
	}
	go func() {
		<-conn.HandshakeComplete()
		st := conn.ConnectionState().TLS
		if st.ECHAccepted && st.ServerName == l.innerSNI {
			l.echAccepted.Add(1)
		}
	}()
	return conn, nil
}

func TestMasqueQUICECHAndRejectionRetry(t *testing.T) {
	const (
		outerSNI = "outer-quic.example"
		innerSNI = "inner-masque.internal"
	)
	_, staleList := makeMasqueECH(t, 1, outerSNI)
	activeKey, _ := makeMasqueECH(t, 2, outerSNI)

	var echAccepted atomic.Int32
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: udpConn}
	t.Cleanup(func() {
		_ = tr.Close()
		_ = udpConn.Close()
	})

	srvTLS := &utls.Config{
		MinVersion:               utls.VersionTLS13,
		NextProtos:               []string{http3.NextProtoH3},
		Certificates:             []utls.Certificate{makeMasqueECHCert(t, innerSNI, outerSNI)},
		EncryptedClientHelloKeys: []utls.EncryptedClientHelloKey{activeKey},
	}
	ln, err := tr.ListenEarly(srvTLS, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	h3Srv := &http3.Server{
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || r.TLS.ServerName != innerSNI {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			str := w.(http3.HTTPStreamer).HTTPStream()
			w.WriteHeader(http.StatusOK)
			_, _ = io.Copy(str, str)
		}),
	}
	inspectLn := &echInspectEarlyListener{
		EarlyListener: ln,
		innerSNI:      innerSNI,
		echAccepted:   &echAccepted,
	}
	go func() { _ = h3Srv.ServeListener(inspectLn) }()
	t.Cleanup(func() { _ = h3Srv.Close() })

	cli, err := NewClient(
		udpConn.LocalAddr().String(),
		innerSNI,
		true,
		WithZeroRTT(), // verify ECH safely disables 0-RTT DialEarly
		WithStrictConnect(),
		WithECH(ech.Options{
			Enabled: true,
			Config:  base64.StdEncoding.EncodeToString(staleList),
		}),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := cli.DialContext(ctx, "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("DialContext over QUIC ECH with rejection retry failed: %v", err)
	}
	defer conn.Close()

	payload := []byte("quic-ech-retry-ok")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q, want %q", got, payload)
	}
	deadline := time.Now().Add(2 * time.Second)
	for echAccepted.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if echAccepted.Load() != 1 {
		t.Fatalf("expected server ECHAccepted=1, got %d", echAccepted.Load())
	}
}
