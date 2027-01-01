package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

type testCertBundle struct {
	caPEM      []byte
	caCert     *x509.Certificate
	caKey      *ecdsa.PrivateKey
	serverCert tls.Certificate
	serverLeaf *x509.Certificate
	clientCert tls.Certificate
	clientPEM  []byte
	clientKey  []byte
}

func makeTestBundle(t *testing.T, dnsNames ...string) testCertBundle {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "server"},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvLeaf, err := x509.ParseCertificate(srvDER)
	if err != nil {
		t.Fatal(err)
	}

	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cliKeyDER, err := x509.MarshalECPrivateKey(cliKey)
	if err != nil {
		t.Fatal(err)
	}
	cliCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER})
	cliKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER})
	cliTLSCert, err := tls.X509KeyPair(cliCertPEM, cliKeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	return testCertBundle{
		caPEM:      caPEM,
		caCert:     caCert,
		caKey:      caKey,
		serverCert: tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey, Leaf: srvLeaf},
		serverLeaf: srvLeaf,
		clientCert: cliTLSCert,
		clientPEM:  cliCertPEM,
		clientKey:  cliKeyPEM,
	}
}

func startTestTLSServer(t *testing.T, srvCfg *tls.Config, gotSNI *string) string {
	t.Helper()
	if gotSNI != nil {
		orig := srvCfg.GetCertificate
		srvCfg.GetCertificate = func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			*gotSNI = chi.ServerName
			if orig != nil {
				return orig(chi)
			}
			return &srvCfg.Certificates[0], nil
		}
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func dialWithUTLS(addr string, cfg *utls.Config) error {
	raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return err
	}
	defer raw.Close()
	uconn := utls.Client(raw, cfg)
	defer uconn.Close()
	return uconn.Handshake()
}

func TestCustomCAPinsMTLSAndVerifyName(t *testing.T) {
	bundle := makeTestBundle(t, "backend.internal")
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, bundle.caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCAFile(caFile); err != nil {
		t.Fatalf("ValidateCAFile: %v", err)
	}

	var gotSNI string
	addr := startTestTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{bundle.serverCert},
	}, &gotSNI)

	// 1. Custom CA via file + decoupled VerifyName (SNI on wire stays front.example).
	cfg := &utls.Config{ServerName: "front.example"}
	if err := ApplyUTLS(cfg, Options{CAPath: caFile, VerifyName: "backend.internal"}); err != nil {
		t.Fatalf("ApplyUTLS ca_path+verify_name: %v", err)
	}
	if err := dialWithUTLS(addr, cfg); err != nil {
		t.Fatalf("expected handshake with custom CA + VerifyName to pass, got: %v", err)
	}
	if gotSNI != "front.example" {
		t.Fatalf("wire SNI = %q, want front.example", gotSNI)
	}

	// Wrong VerifyName must fail.
	badName := &utls.Config{ServerName: "front.example"}
	if err := ApplyUTLS(badName, Options{
		CA:         base64.StdEncoding.EncodeToString(bundle.caPEM),
		VerifyName: "wrong.internal",
	}); err != nil {
		t.Fatal(err)
	}
	if err := dialWithUTLS(addr, badName); err == nil {
		t.Fatal("expected wrong VerifyName to fail handshake")
	}

	// 2. Cert SHA-256 pin (colon-separated hex) succeeds even with unrelated CA file.
	otherBundle := makeTestBundle(t, "unrelated.internal")
	otherCA := filepath.Join(dir, "other-ca.pem")
	if err := os.WriteFile(otherCA, otherBundle.caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	certSum := sha256.Sum256(bundle.serverLeaf.Raw)
	certHex := hex.EncodeToString(certSum[:])
	colonHex := certHex[:2] + ":" + certHex[2:]
	pinCfg := &utls.Config{ServerName: "front.example"}
	if err := ApplyUTLS(pinCfg, Options{
		CAPath:            otherCA,
		AppendSystemRoots: true,
		CertPinSHA256:     "sha256:" + colonHex,
	}); err != nil {
		t.Fatal(err)
	}
	if err := dialWithUTLS(addr, pinCfg); err != nil {
		t.Fatalf("expected pinned cert to succeed even with unrelated global CA: %v", err)
	}

	// 3. SPKI SHA-256 pin (base64, multi-pin CSV) succeeds and mismatch fails.
	spkiSum := sha256.Sum256(bundle.serverLeaf.RawSubjectPublicKeyInfo)
	badPin := base64.StdEncoding.EncodeToString(make([]byte, sha256.Size))
	goodSPKI := base64.RawStdEncoding.EncodeToString(spkiSum[:])
	spkiCfg := &utls.Config{ServerName: "front.example"}
	if err := ApplyUTLS(spkiCfg, Options{SPKIPinSHA256: badPin + ",spki:" + goodSPKI}); err != nil {
		t.Fatal(err)
	}
	if err := dialWithUTLS(addr, spkiCfg); err != nil {
		t.Fatalf("expected matching SPKI pin to pass, got: %v", err)
	}
	missCfg := &utls.Config{ServerName: "front.example"}
	if err := ApplyUTLS(missCfg, Options{SPKIPinSHA256: badPin}); err != nil {
		t.Fatal(err)
	}
	if err := dialWithUTLS(addr, missCfg); err == nil {
		t.Fatal("expected mismatched SPKI pin to fail")
	}

	// 4. mTLS client cert authentication.
	clientPool := x509.NewCertPool()
	clientPool.AddCert(bundle.caCert)
	mtlsAddr := startTestTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{bundle.serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientPool,
	}, nil)

	noCliCfg := &utls.Config{ServerName: "backend.internal"}
	if err := ApplyUTLS(noCliCfg, Options{CAPath: caFile}); err != nil {
		t.Fatal(err)
	}
	if err := func() error {
		raw, err := net.DialTimeout("tcp", mtlsAddr, 2*time.Second)
		if err != nil {
			return err
		}
		defer raw.Close()
		uconn := utls.Client(raw, noCliCfg)
		defer uconn.Close()
		if err := uconn.Handshake(); err != nil {
			return err
		}
		_ = uconn.SetReadDeadline(time.Now().Add(time.Second))
		var one [1]byte
		_, err = uconn.Read(one[:])
		return err
	}(); err == nil {
		t.Fatal("expected mTLS server to reject client without certificate")
	}

	cliCfg := &utls.Config{ServerName: "backend.internal"}
	if err := ApplyUTLS(cliCfg, Options{
		CAPath:     caFile,
		ClientCert: base64.StdEncoding.EncodeToString(bundle.clientPEM),
		ClientKey:  string(bundle.clientKey),
	}); err != nil {
		t.Fatal(err)
	}
	if err := dialWithUTLS(mtlsAddr, cliCfg); err != nil {
		t.Fatalf("expected mTLS handshake to succeed, got: %v", err)
	}

	// Half-configured mTLS must error at compile time.
	if _, err := Compile(Options{ClientCert: string(bundle.clientPEM)}); err == nil {
		t.Fatal("expected error when client_cert is set without client_key")
	}
}

func TestMergeAndEmptyZeroAlloc(t *testing.T) {
	base := Options{CAPath: "/global.pem", AppendSystemRoots: true, VerifyName: "global.example"}
	merged := Merge(base, Options{CAPath: "/node.pem"})
	if merged.CAPath != "/node.pem" || merged.AppendSystemRoots {
		t.Fatalf("override CA should replace base and clear AppendSystemRoots: %+v", merged)
	}
	if merged.VerifyName != "global.example" {
		t.Fatalf("expected VerifyName inherited from base, got %q", merged.VerifyName)
	}

	ucfg := &utls.Config{}
	scfg := &tls.Config{}
	allocs := testing.AllocsPerRun(100, func() {
		if err := ApplyUTLS(ucfg, Options{}); err != nil {
			t.Fatal(err)
		}
		if err := ApplyStdTLS(scfg, Options{}); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("empty ApplyUTLS/ApplyStdTLS allocs = %v, want 0", allocs)
	}
}
