package anytls

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	utls "github.com/refraction-networking/utls"
)

type anytlsCaptureDialer struct {
	firstWrite atomic.Int64
}

type anytlsCaptureConn struct {
	net.Conn
	d *anytlsCaptureDialer
}

func (c *anytlsCaptureConn) Write(p []byte) (int, error) {
	c.d.firstWrite.CompareAndSwap(0, int64(len(p)))
	return c.Conn.Write(p)
}

func (d *anytlsCaptureDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var nd net.Dialer
	c, err := nd.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return &anytlsCaptureConn{Conn: c, d: d}, nil
}
func (d *anytlsCaptureDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, netproxy.UnsupportedTunnelTypeError
}
func (d *anytlsCaptureDialer) Connect() error    { return nil }
func (d *anytlsCaptureDialer) Disconnect() error { return nil }
func (d *anytlsCaptureDialer) Alive() bool       { return true }

func makeAnyTLSTestCert(t *testing.T, dnsNames ...string) tls.Certificate {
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

func makeAnyTLSECH(t *testing.T, configID byte, publicName string) (tls.EncryptedClientHelloKey, []byte) {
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

func TestAnyTLSUTLSFragmentAndECHRetry(t *testing.T) {
	const (
		password = "secret"
		outerSNI = "outer-anytls.example"
		innerSNI = "inner-anytls.internal"
	)
	wantKey := sha256.Sum256([]byte(password))
	_, staleList := makeAnyTLSECH(t, 1, outerSNI)
	activeKey, _ := makeAnyTLSECH(t, 2, outerSNI)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	cert := makeAnyTLSTestCert(t, innerSNI, outerSNI)
	var echAccepted atomic.Int32
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				srv := tls.Server(c, &tls.Config{
					MinVersion:               tls.VersionTLS13,
					Certificates:             []tls.Certificate{cert},
					EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{activeKey},
				})
				defer srv.Close()
				if err := srv.Handshake(); err != nil {
					return
				}
				if srv.ConnectionState().ECHAccepted {
					echAccepted.Add(1)
				}
				var auth [34]byte
				if _, err := io.ReadFull(srv, auth[:]); err != nil {
					return
				}
				if !bytes.Equal(auth[:32], wantKey[:]) {
					return
				}
				// Strip the SOCKS5 target address prefix (1 + 1 + len("example.com") + 2)
				// from the first cmdPSH frame before echoing payload bytes back.
				strippedAddr := false
				var hdr [headerOverHeadSize]byte
				for {
					if _, err := io.ReadFull(srv, hdr[:]); err != nil {
						return
					}
					n := binary.BigEndian.Uint16(hdr[5:])
					data := make([]byte, n)
					if n > 0 {
						if _, err := io.ReadFull(srv, data); err != nil {
							return
						}
					}
					if hdr[0] == cmdSYN {
						// Reply with cmdSYNACK.
						reply := [headerOverHeadSize]byte{cmdSYNACK}
						copy(reply[1:5], hdr[1:5])
						_, _ = srv.Write(reply[:])
					} else if hdr[0] == cmdPSH && n > 0 {
						if !strippedAddr && len(data) >= 15 {
							data = data[15:]
							strippedAddr = true
						}
						if len(data) == 0 {
							continue
						}
						out := make([]byte, headerOverHeadSize+len(data))
						copy(out[0:5], hdr[0:5])
						binary.BigEndian.PutUint16(out[5:7], uint16(len(data)))
						copy(out[headerOverHeadSize:], data)
						if _, err := srv.Write(out); err != nil {
							return
						}
					}
				}
			}(raw)
		}
	}()

	zero := 0
	capDialer := &anytlsCaptureDialer{}
	d, err := NewDialer(capDialer, protocol.Header{
		ProxyAddress: ln.Addr().String(),
		Password:     password,
		Feature1: &Feature1{
			MinIdleSession: &zero,
			SessionAsConn:  true,
			TlsOption: &dialer.ExtraOption{
				TlsImplementation:   "utls",
				UtlsImitate:         "chrome_133",
				TlsFragment:         true,
				TlsFragmentLength:   "10-20",
				TlsFragmentInterval: "1-2",
			},
		},
		TlsConfig: &utls.Config{
			ServerName:         innerSNI,
			InsecureSkipVerify: true,
		},
		ECH: ech.Options{
			Enabled: true,
			Config:  base64.StdEncoding.EncodeToString(staleList),
		},
	})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	defer d.Disconnect()

	// Open two separate sessions to verify uTLS ClientHello works repeatedly with no cache/PSK issue.
	for i := range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, err := d.DialContext(ctx, "tcp", "example.com:443")
		cancel()
		if err != nil {
			t.Fatalf("session %d DialContext: %v", i, err)
		}
		payload := []byte("anytls-utls-fragment-ech-ok")
		if _, err := conn.Write(payload); err != nil {
			_ = conn.Close()
			t.Fatalf("session %d Write: %v", i, err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil {
			_ = conn.Close()
			t.Fatalf("session %d ReadFull: %v", i, err)
		}
		_ = conn.Close()
		if !bytes.Equal(got, payload) {
			t.Fatalf("session %d mismatch: got %q, want %q", i, got, payload)
		}
	}
	if first := capDialer.firstWrite.Load(); first == 0 || first > 25 {
		t.Fatalf("expected fragmented ClientHello first write <= 25 bytes, got %d", first)
	}
	if echAccepted.Load() != 2 {
		t.Fatalf("expected ECHAccepted=2 across 2 sessions, got %d", echAccepted.Load())
	}
}
