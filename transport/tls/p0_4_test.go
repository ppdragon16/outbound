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

func TestFragmentConnOnlyFragmentsPlaintextClientHello(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var writes [][]byte
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 256)
		for {
			n, err := c2.Read(buf)
			if err != nil {
				return
			}
			writes = append(writes, append([]byte(nil), buf[:n]...))
		}
	}()

	fc := NewFragmentConn(c1, 5, 10, 0, 0)

	// Non-ClientHello handshake record (e.g. TLS 1.2 encrypted Finished: type 22, msgType != 1).
	finished := make([]byte, 5+32)
	finished[0] = 22
	finished[1] = 0x03
	finished[2] = 0x03
	finished[4] = 32
	finished[5] = 0xaa
	if n, err := fc.Write(finished); err != nil || n != len(finished) {
		t.Fatalf("Write finished: n=%d err=%v", n, err)
	}
	if !fc.done.Load() {
		t.Fatal("expected FragmentConn.done after non-ClientHello handshake record")
	}

	// Fake ClientHello-shaped ciphertext chunk after done=true must pass through untouched.
	post := make([]byte, 5+24)
	post[0] = 22
	post[1] = 0x03
	post[2] = 0x03
	post[4] = 24
	post[5] = 1
	post[8] = 20
	if n, err := fc.Write(post); err != nil || n != len(post) {
		t.Fatalf("Write post: n=%d err=%v", n, err)
	}
	_ = c1.Close()
	<-done

	if len(writes) != 2 || !bytes.Equal(writes[0], finished) || !bytes.Equal(writes[1], post) {
		t.Fatalf("expected 2 unfragmented writes, got %d: %x", len(writes), writes)
	}
}

func TestTLS12WithFragmentSucceeds(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cert := makeTestCert(t, "tls12.internal")
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		srv := tls.Server(raw, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MaxVersion:   tls.VersionTLS12,
		})
		if err := srv.Handshake(); err != nil {
			return
		}
		_, _ = io.Copy(srv, srv)
	}()

	cfg := &TLSConfig{
		Sni:           "tls12.internal",
		AllowInsecure: true,
		Alpn:          "h2, , http/1.1",
	}
	d, err := cfg.Dialer(&dialer.ExtraOption{
		TlsFragment:         true,
		TlsFragmentLength:   "10-20",
		TlsFragmentInterval: "0-0",
	}, tcpDirectDialer{})
	if err != nil {
		t.Fatalf("Dialer: %v", err)
	}
	if got := d.(*Tls).tlsConfig.NextProtos; len(got) != 2 || got[0] != "h2" || got[1] != "http/1.1" {
		t.Fatalf("NextProtos = %v, want [h2 http/1.1]", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("TLS 1.2 fragmented DialContext: %v", err)
	}
	defer conn.Close()
	msg := []byte("tls12-frag-ok")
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

func TestRealityRandomizedNoALPNStillSendsALPN(t *testing.T) {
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
	rl := &realitytest.Listener{
		Listener: ln,
		Priv:     priv,
		ShortID:  sid,
		ALPN:     []string{"h2", "http/1.1"},
	}
	go func() {
		c, err := rl.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	rawURL := "reality://" + ln.Addr().String() + "?sni=reality.internal&fp=randomizednoalpn&sid=" + sidHex + "&pbk=" + pbk + "&alpn=h2"
	r, err := NewRealityWithOption(rawURL, tcpDirectDialer{}, nil)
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
	rc := conn.(*RealityUConn)
	if got := rc.ConnectionState().NegotiatedProtocol; got != "h2" {
		t.Fatalf("NegotiatedProtocol = %q, want h2", got)
	}
}
