package trojan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/internal/realitytest"
	"github.com/daeuniverse/outbound/netproxy"
	proto "github.com/daeuniverse/outbound/pkg/gun_proto"
	"github.com/daeuniverse/outbound/protocol/direct"
	_ "github.com/daeuniverse/outbound/protocol/trojanc"
	ggrpc "google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type trGunEcho struct {
	proto.UnimplementedGunServiceServer
	hits atomic.Int32
}

func (s *trGunEcho) Tun(stream ggrpc.BidiStreamingServer[proto.Hunk, proto.Hunk]) error {
	s.hits.Add(1)
	for {
		h, err := stream.Recv()
		if err != nil {
			return nil
		}
		_ = stream.Send(&proto.Hunk{Data: h.Data})
	}
}

type trCaptureDialer struct {
	firstWrite atomic.Int64
}

type trCaptureConn struct {
	net.Conn
	d *trCaptureDialer
}

func (c *trCaptureConn) Write(p []byte) (int, error) {
	c.d.firstWrite.CompareAndSwap(0, int64(len(p)))
	return c.Conn.Write(p)
}

func (d *trCaptureDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var nd net.Dialer
	c, err := nd.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return &trCaptureConn{Conn: c, d: d}, nil
}
func (d *trCaptureDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, netproxy.UnsupportedTunnelTypeError
}
func (d *trCaptureDialer) Connect() error    { return nil }
func (d *trCaptureDialer) Disconnect() error { return nil }
func (d *trCaptureDialer) Alive() bool       { return true }

func makeTrSelfSignedCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func TestTrojanRealityUTLSAndFragment(t *testing.T) {
	priv, pbk := realitytest.GenerateKeyPair(t)
	const sidHex = "0f1e2d3c"
	sidBytes, _ := hex.DecodeString(sidHex)
	var sid [8]byte
	copy(sid[:], sidBytes)

	// 1. Parse / ExportToURL round-trip for REALITY fields.
	orig := "trojan-go://pw@example.com:443?type=grpc&serviceName=GunService&security=reality&sni=reality.internal&alpn=h2&fp=chrome_133&pbk=" + pbk + "&sid=" + sidHex + "&spx=%2F#t-reality"
	parsed, err := ParseTrojanURL(orig)
	if err != nil {
		t.Fatalf("ParseTrojanURL: %v", err)
	}
	reparsed, err := ParseTrojanURL(parsed.ExportToURL())
	if err != nil {
		t.Fatalf("re-parse ExportToURL: %v", err)
	}
	if reparsed.Security != "reality" || reparsed.Fingerprint != "chrome_133" || reparsed.PublicKey != pbk || reparsed.ShortId != sidHex || reparsed.Alpn != "h2" {
		t.Fatalf("round-trip mismatch: %+v", reparsed)
	}

	// Backward compatibility: non-REALITY trojan URL omits security/fp/pbk/sid/spx/alpn.
	legacy, err := ParseTrojanURL("trojan://pw@example.com:443?sni=example.com#legacy")
	if err != nil {
		t.Fatalf("ParseTrojanURL legacy: %v", err)
	}
	if got := legacy.ExportToURL(); strings.Contains(got, "security=") || strings.Contains(got, "pbk=") || strings.Contains(got, "fp=") || strings.Contains(got, "alpn=") {
		t.Fatalf("ExportToURL leaked new params into legacy trojan URL: %s", got)
	}

	// 2. Dialer builds cleanly across TCP, gRPC, WS, HTTPUpgrade with REALITY.
	for _, typ := range []string{"", "grpc", "ws", "httpupgrade"} {
		tr := &Trojan{
			Server:      "127.0.0.1",
			Port:        443,
			Password:    "pw",
			Sni:         "reality.internal",
			Type:        typ,
			Security:    "reality",
			Fingerprint: "chrome_133",
			PublicKey:   pbk,
			ShortId:     sidHex,
			Protocol:    "trojan-go",
		}
		d, err := tr.Dialer(&dialer.ExtraOption{
			TlsFragment:         true,
			TlsFragmentLength:   "10-20",
			TlsFragmentInterval: "1-2",
		}, direct.Direct)
		if err != nil {
			t.Fatalf("Trojan.Dialer(type=%q, reality) failed: %v", typ, err)
		}
		_ = d.Disconnect()
	}

	// 3. E2E: Trojan + REALITY + gRPC.
	t.Run("e2e_trojan_reality_grpc", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		gunSrv := &trGunEcho{}
		srv := ggrpc.NewServer(ggrpc.Creds(insecure.NewCredentials()))
		proto.RegisterGunServiceServer(srv, gunSrv)
		go func() {
			_ = srv.Serve(&realitytest.Listener{Listener: ln, Priv: priv, ShortID: sid, ALPN: []string{"h2"}})
		}()
		defer srv.Stop()

		link := "trojan-go://pw@" + ln.Addr().String() + "?type=grpc&serviceName=GunService&security=reality&sni=reality.internal&alpn=h2&fp=chrome_133&pbk=" + pbk + "&sid=" + sidHex
		tr, err := ParseTrojanURL(link)
		if err != nil {
			t.Fatal(err)
		}
		d, err := tr.Dialer(&dialer.ExtraOption{}, direct.Direct)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Disconnect()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := d.DialContext(ctx, "tcp", "example.com:443")
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("ping"))
		deadline := time.Now().Add(2 * time.Second)
		for gunSrv.hits.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if gunSrv.hits.Load() == 0 {
			t.Fatal("gRPC server did not observe Trojan+REALITY stream")
		}
	})

	// 4. E2E: Trojan + uTLS + tls_fragment + gRPC.
	t.Run("e2e_trojan_utls_fragment_grpc", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		tlsLn := tls.NewListener(ln, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"h2"},
			Certificates: []tls.Certificate{makeTrSelfSignedCert(t, "trojan.internal")},
		})
		gunSrv := &trGunEcho{}
		srv := ggrpc.NewServer()
		proto.RegisterGunServiceServer(srv, gunSrv)
		go func() { _ = srv.Serve(tlsLn) }()
		defer srv.Stop()

		link := "trojan-go://pw@" + ln.Addr().String() + "?type=grpc&serviceName=GunService&sni=trojan.internal&allowInsecure=1&fp=chrome_133"
		tr, err := ParseTrojanURL(link)
		if err != nil {
			t.Fatal(err)
		}
		capDialer := &trCaptureDialer{}
		d, err := tr.Dialer(&dialer.ExtraOption{
			TlsFragment:         true,
			TlsFragmentLength:   "10-20",
			TlsFragmentInterval: "1-2",
		}, capDialer)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Disconnect()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := d.DialContext(ctx, "tcp", "example.com:443")
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("ping"))
		deadline := time.Now().Add(2 * time.Second)
		for gunSrv.hits.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if gunSrv.hits.Load() == 0 {
			t.Fatal("gRPC server did not observe Trojan+uTLS+fragment stream")
		}
		if first := capDialer.firstWrite.Load(); first == 0 || first > 25 {
			t.Fatalf("expected fragmented ClientHello first write <= 25 bytes, got %d", first)
		}
	})
}
