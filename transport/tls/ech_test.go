package tls

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/dialer"
	utls "github.com/refraction-networking/utls"
)

type tcpDirectDialer struct{}

func (tcpDirectDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}
func (tcpDirectDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}
func (tcpDirectDialer) Connect() error    { return nil }
func (tcpDirectDialer) Disconnect() error { return nil }
func (tcpDirectDialer) Alive() bool       { return true }

func makeTestCert(t *testing.T, dnsNames ...string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func makeTestECH(t *testing.T, configID byte, publicName string) (key tls.EncryptedClientHelloKey, list []byte) {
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

	list = binary.BigEndian.AppendUint16(list, uint16(len(cfg)))
	list = append(list, cfg...)

	key = tls.EncryptedClientHelloKey{
		Config:      cfg,
		PrivateKey:  k.Bytes(),
		SendAsRetry: true,
	}
	return key, list
}

func startECHServer(t *testing.T, echKey tls.EncryptedClientHelloKey, innerSNI, outerSNI string) (addr string, acceptedCount, rejectedCount *atomic.Int32) {
	t.Helper()
	cert := makeTestCert(t, innerSNI, outerSNI)
	srvCfg := &tls.Config{
		MinVersion:               tls.VersionTLS13,
		Certificates:             []tls.Certificate{cert},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{echKey},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	acceptedCount = &atomic.Int32{}
	rejectedCount = &atomic.Int32{}

	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc := tls.Server(c, srvCfg)
				if err := sc.Handshake(); err != nil {
					rejectedCount.Add(1)
					return
				}
				state := sc.ConnectionState()
				if state.ECHAccepted && state.ServerName == innerSNI {
					acceptedCount.Add(1)
					_, _ = io.Copy(sc, sc)
				} else {
					rejectedCount.Add(1)
				}
			}(raw)
		}
	}()
	return ln.Addr().String(), acceptedCount, rejectedCount
}

func TestTLSECHHandshakeAcrossImplementations(t *testing.T) {
	const (
		outerSNI = "public.example"
		innerSNI = "secret.internal"
	)
	activeKey, activeList := makeTestECH(t, 2, outerSNI)
	addr, accepted, _ := startECHServer(t, activeKey, innerSNI, outerSNI)
	b64Active := base64.StdEncoding.EncodeToString(activeList)

	cases := []struct {
		name string
		impl string
		fp   string
	}{
		{"tls", "tls", ""},
		{"utls_chrome_133", "utls", "chrome_133"},
		{"utls_safari_16_0_no_native_ech_ext", "utls", "safari_16_0"},
		{"utls_randomized", "utls", "random"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := accepted.Load()
			cfg := &TLSConfig{
				Host:          addr,
				Sni:           innerSNI,
				AllowInsecure: true,
				ECH:           ech.Options{Enabled: true, Config: b64Active},
			}
			d, err := cfg.Dialer(&dialer.ExtraOption{
				TlsImplementation: tc.impl,
				UtlsImitate:       tc.fp,
			}, tcpDirectDialer{})
			if err != nil {
				t.Fatalf("Dialer: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				t.Fatalf("DialContext: %v", err)
			}
			defer conn.Close()

			payload := []byte("hello-ech-" + tc.name)
			if _, err := conn.Write(payload); err != nil {
				t.Fatalf("Write: %v", err)
			}
			buf := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, buf); err != nil {
				t.Fatalf("ReadFull: %v", err)
			}
			if !bytes.Equal(buf, payload) {
				t.Fatalf("echo mismatch: got %q, want %q", buf, payload)
			}
			if accepted.Load() != before+1 {
				t.Fatalf("server did not observe ECHAccepted for %s", tc.name)
			}
		})
	}

	// Verify NewUClient preserves native ECH handling for utls.HelloGolang.
	t.Run("utls_hello_golang", func(t *testing.T) {
		before := accepted.Load()
		raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		cfg := &utls.Config{
			ServerName:         innerSNI,
			InsecureSkipVerify: true,
		}
		ech.ApplyUTLS(cfg, activeList)
		uConn, err := NewUClient(raw, cfg, utls.HelloGolang)
		if err != nil {
			t.Fatalf("NewUClient(HelloGolang): %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := uConn.HandshakeContext(ctx); err != nil {
			t.Fatalf("HelloGolang ECH handshake failed: %v", err)
		}
		payload := []byte("hello-golang-ech")
		if _, err := uConn.Write(payload); err != nil {
			t.Fatalf("Write: %v", err)
		}
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(uConn, buf); err != nil || !bytes.Equal(buf, payload) {
			t.Fatalf("echo mismatch: %q %v", buf, err)
		}
		if accepted.Load() != before+1 {
			t.Fatal("server did not observe ECHAccepted for HelloGolang")
		}
	})
}

func TestTLSECHRejectionRetryAndCacheUpdate(t *testing.T) {
	const (
		outerSNI = "public.example"
		innerSNI = "secret.internal"
	)
	_, staleList := makeTestECH(t, 1, outerSNI)
	activeKey, _ := makeTestECH(t, 2, outerSNI)
	addr, accepted, rejected := startECHServer(t, activeKey, innerSNI, outerSNI)

	for _, tc := range []struct {
		name string
		impl string
		fp   string
	}{
		{"tls", "tls", ""},
		{"utls_safari_16_0", "utls", "safari_16_0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			accBefore := accepted.Load()
			rejBefore := rejected.Load()

			cfg := &TLSConfig{
				Host:          addr,
				Sni:           innerSNI,
				AllowInsecure: true,
				ECH: ech.Options{
					Enabled: true,
					Config:  base64.StdEncoding.EncodeToString(staleList),
				},
			}
			d, err := cfg.Dialer(&dialer.ExtraOption{
				TlsImplementation: tc.impl,
				UtlsImitate:       tc.fp,
			}, tcpDirectDialer{})
			if err != nil {
				t.Fatalf("Dialer: %v", err)
			}

			// First dial: stale config rejected -> server sends retry_configs -> automatic retry succeeds.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				t.Fatalf("first DialContext (with ECH retry) failed: %v", err)
			}
			_, _ = conn.Write([]byte("ping"))
			buf := make([]byte, 4)
			if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
				t.Fatalf("echo failed: %q %v", buf, err)
			}
			_ = conn.Close()

			if accepted.Load() != accBefore+1 {
				t.Fatalf("expected 1 ECHAccepted after retry, got %d", accepted.Load()-accBefore)
			}
			if rejected.Load() == rejBefore {
				t.Fatal("expected initial stale attempt to be rejected before retry")
			}

			// Second dial reuses cached retry_configs with zero additional rejections.
			rejAfterFirst := rejected.Load()
			conn2, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				t.Fatalf("second DialContext failed: %v", err)
			}
			_, _ = conn2.Write([]byte("pong"))
			if _, err := io.ReadFull(conn2, buf); err != nil || string(buf) != "pong" {
				t.Fatalf("second echo failed: %q %v", buf, err)
			}
			_ = conn2.Close()

			if rejected.Load() != rejAfterFirst {
				t.Fatalf("second dial should use cached retry_configs without rejection (rejected %d -> %d)", rejAfterFirst, rejected.Load())
			}
		})
	}
}
