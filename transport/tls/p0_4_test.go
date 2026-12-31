package tls

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/internal/realitytest"
	"github.com/daeuniverse/outbound/netproxy"
)

type writeCaptureDialer struct {
	firstWrite atomic.Int64
	writes     atomic.Int32
}

type writeCaptureConn struct {
	net.Conn
	d *writeCaptureDialer
}

func (c *writeCaptureConn) Write(p []byte) (int, error) {
	c.d.writes.Add(1)
	c.d.firstWrite.CompareAndSwap(0, int64(len(p)))
	return c.Conn.Write(p)
}

func (d *writeCaptureDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var nd net.Dialer
	c, err := nd.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return &writeCaptureConn{Conn: c, d: d}, nil
}
func (d *writeCaptureDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, netproxy.UnsupportedTunnelTypeError
}
func (d *writeCaptureDialer) Connect() error    { return nil }
func (d *writeCaptureDialer) Disconnect() error { return nil }
func (d *writeCaptureDialer) Alive() bool       { return true }

func TestTLSConfigDefaultsImplAndDynamicHost(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cert := makeTestCert(t, "dyn.internal")
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		srv := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}})
		if err := srv.Handshake(); err != nil {
			return
		}
		_, _ = io.Copy(srv, srv)
	}()

	cfg := &TLSConfig{Sni: "dyn.internal", AllowInsecure: true} // empty Host + empty TlsImplementation
	d, err := cfg.Dialer(&dialer.ExtraOption{}, tcpDirectDialer{})
	if err != nil {
		t.Fatalf("Dialer: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("DialContext dynamic host: %v", err)
	}
	defer conn.Close()
	msg := []byte("dynamic-host-ok")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q, want %q", got, msg)
	}
}

func TestRealityWithFragmentAndALPN(t *testing.T) {
	const sidHex = "01020304"
	priv, pbk := realitytest.GenerateKeyPair(t)
	sidRaw, _ := hex.DecodeString(sidHex)
	var sid [8]byte
	copy(sid[:], sidRaw)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var negotiated atomic.Value
	negotiated.Store("")
	rl := &realitytest.Listener{
		Listener:    ln,
		Priv:        priv,
		ShortID:     sid,
		ALPN:        []string{"h2", "http/1.1"},
		OnHandshake: func(c *realitytest.Conn) { negotiated.Store(c.NegotiatedALPN()) },
	}
	go func() {
		for {
			c, err := rl.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	capDialer := &writeCaptureDialer{}
	rawURL := "reality://" + ln.Addr().String() + "?sni=reality.internal&fp=chrome_133&sid=" + sidHex + "&pbk=" + pbk + "&alpn=h2"
	r, err := NewRealityWithOption(rawURL, capDialer, &dialer.ExtraOption{
		TlsFragment:         true,
		TlsFragmentLength:   "10-20",
		TlsFragmentInterval: "1-2",
	})
	if err != nil {
		t.Fatalf("NewRealityWithOption: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := r.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Reality DialContext: %v", err)
	}
	defer conn.Close()

	rc, ok := conn.(*RealityUConn)
	if !ok || !rc.Verified {
		t.Fatalf("expected verified *RealityUConn, got %T", conn)
	}
	if first := capDialer.firstWrite.Load(); first == 0 || first > 25 {
		t.Fatalf("expected fragmented ClientHello first write <= 25 bytes, got %d", first)
	}
	if capDialer.writes.Load() < 5 {
		t.Fatalf("expected multiple fragmented writes, got %d", capDialer.writes.Load())
	}
	if gotALPN := rc.ConnectionState().NegotiatedProtocol; gotALPN != "h2" {
		t.Fatalf("client negotiated ALPN = %q, want h2", gotALPN)
	}
	deadline := time.Now().Add(time.Second)
	for negotiated.Load().(string) == "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if gotALPN := negotiated.Load().(string); gotALPN != "h2" {
		t.Fatalf("server negotiated ALPN = %q, want h2", gotALPN)
	}

	payload := []byte("reality-fragment-alpn-ok")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q, want %q", got, payload)
	}
}
