package httpupgrade

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
)

type fragmentRecordDialer struct {
	firstWrite atomic.Int64
	maxWrite   atomic.Int64
	resetMax   atomic.Bool
}

type fragmentRecordConn struct {
	net.Conn
	d *fragmentRecordDialer
}

func (c *fragmentRecordConn) Write(p []byte) (int, error) {
	c.d.firstWrite.CompareAndSwap(0, int64(len(p)))
	if c.d.resetMax.CompareAndSwap(true, false) {
		c.d.maxWrite.Store(0)
	}
	for {
		cur := c.d.maxWrite.Load()
		if int64(len(p)) <= cur || c.d.maxWrite.CompareAndSwap(cur, int64(len(p))) {
			break
		}
	}
	return c.Conn.Write(p)
}

func (d *fragmentRecordDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var nd net.Dialer
	c, err := nd.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return &fragmentRecordConn{Conn: c, d: d}, nil
}
func (d *fragmentRecordDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, netproxy.UnsupportedTunnelTypeError
}
func (d *fragmentRecordDialer) Connect() error    { return nil }
func (d *fragmentRecordDialer) Disconnect() error { return nil }
func (d *fragmentRecordDialer) Alive() bool       { return true }

func makeTestECH(t *testing.T, configID byte, publicName string) (tls.EncryptedClientHelloKey, []byte) {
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

func TestHTTPUpgradeUTLSFragmentAndECHRetry(t *testing.T) {
	cert := upgradeSelfSignedCert(t)
	_, staleECH := makeTestECH(t, 1, "outer.example")
	activeKey, _ := makeTestECH(t, 2, "outer.example")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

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
					NextProtos:               []string{"http/1.1"},
					EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{activeKey},
				})
				defer srv.Close()
				if err := srv.Handshake(); err != nil {
					return
				}
				if srv.ConnectionState().ECHAccepted {
					echAccepted.Add(1)
				}
				br := bufio.NewReader(srv)
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" {
						break
					}
				}
				_, _ = srv.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n"))
				_, _ = io.Copy(io.Discard, br)
			}(raw)
		}
	}()

	rec := &fragmentRecordDialer{}
	d, err := NewDialerWithOption(
		"https://"+ln.Addr().String()+"/up?serverName=example.com&host=example.com&path=/up&allowInsecure=true&ech="+base64.StdEncoding.EncodeToString(staleECH),
		rec,
		&dialer.ExtraOption{
			TlsImplementation:   "utls",
			UtlsImitate:         "chrome_133",
			TlsFragment:         true,
			TlsFragmentLength:   "10-20",
			TlsFragmentInterval: "1-2",
		},
	)
	if err != nil {
		t.Fatalf("NewDialerWithOption: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()

	if first := rec.firstWrite.Load(); first == 0 || first > 25 {
		t.Fatalf("expected fragmented ClientHello first write <= 25 bytes, got %d", first)
	}
	if echAccepted.Load() != 1 {
		t.Fatalf("expected ECHAccepted=1, got %d", echAccepted.Load())
	}

	// Verify post-handshake one-record-per-write camouflage invariant.
	rec.resetMax.Store(true)
	burst := bytes.Repeat([]byte("A"), 64*1024)
	if _, err := conn.Write(burst); err != nil {
		t.Fatal(err)
	}
	if got := rec.maxWrite.Load(); got > maxUpgradeTLSWriteBound {
		t.Fatalf("underlying write reached %d bytes (> %d)", got, maxUpgradeTLSWriteBound)
	}
}

func TestUseFingerprintNameConcurrentWithUpgradeRequestBytes(t *testing.T) {
	d, err := NewDialer("http://127.0.0.1:80/up?host=example.com&path=/up", nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 20 {
			if i%2 == 0 {
				d.UseFingerprintName("chrome_133")
			} else {
				d.UseFingerprintName("firefox_120")
			}
		}
	}()
	for range 20 {
		if _, err := d.upgradeRequestBytes(); err != nil {
			t.Fatal(err)
		}
	}
	<-done
}
