package ws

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
	"io"
	"math/big"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/gorilla/websocket"
)

func makeWSECH(t *testing.T, configID byte, publicName string) (tls.EncryptedClientHelloKey, []byte) {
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

	return tls.EncryptedClientHelloKey{
		Config:      cfg,
		PrivateKey:  k.Bytes(),
		SendAsRetry: true,
	}, list
}

func makeWSTestCert(t *testing.T, dnsNames ...string) tls.Certificate {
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

func TestWSSECHAndRetryWithEarlyData(t *testing.T) {
	const (
		outerSNI = "outer-ws.example"
		innerSNI = "inner-ws.internal"
	)
	_, staleList := makeWSECH(t, 1, outerSNI)
	activeKey, _ := makeWSECH(t, 2, outerSNI)

	var echAccepted atomic.Int32
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || !r.TLS.ECHAccepted || r.TLS.ServerName != innerSNI {
				http.Error(w, "ECH not accepted", http.StatusForbidden)
				return
			}
			echAccepted.Add(1)
			edRaw := r.Header.Get("Sec-WebSocket-Protocol")
			var edBytes []byte
			if edRaw != "" {
				var err error
				edBytes, err = base64.RawURLEncoding.DecodeString(edRaw)
				if err != nil {
					http.Error(w, "bad ed", http.StatusBadRequest)
					return
				}
			}
			c, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer c.Close()
			if len(edBytes) > 0 {
				_ = c.WriteMessage(websocket.BinaryMessage, edBytes)
			}
			for {
				mt, msg, err := c.ReadMessage()
				if err != nil {
					return
				}
				if err := c.WriteMessage(mt, msg); err != nil {
					return
				}
			}
		}),
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(rawLn, &tls.Config{
		MinVersion:               tls.VersionTLS13,
		Certificates:             []tls.Certificate{makeWSTestCert(t, innerSNI, outerSNI)},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{activeKey},
	})
	defer tlsLn.Close()
	go func() { _ = srv.Serve(tlsLn) }()
	defer srv.Close()

	addr := rawLn.Addr().String()
	staleB64 := base64.StdEncoding.EncodeToString(staleList)

	for _, tc := range []struct {
		name string
		impl string
		fp   string
		ed   int
	}{
		{"tls_normal", "tls", "", 0},
		{"utls_safari_normal", "utls", "safari_16_0", 0},
		{"utls_early_data", "utls", "chrome_133", 2048},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := echAccepted.Load()
			cfg := &WsConfig{
				Scheme:        "wss",
				Host:          addr,
				Path:          "/ws",
				Hostname:      innerSNI,
				Sni:           innerSNI,
				AllowInsecure: true,
				MaxEarlyData:  tc.ed,
				ECH:           ech.Options{Enabled: true, Config: staleB64},
			}
			d, err := cfg.Dialer(&dialer.ExtraOption{
				TlsImplementation: tc.impl,
				UtlsImitate:       tc.fp,
			}, stdTCPDialer{})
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

			payload := []byte("ws-ech-" + tc.name)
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
			if echAccepted.Load() != before+1 {
				t.Fatalf("server did not observe ECHAccepted for %s", tc.name)
			}
		})
	}
}
