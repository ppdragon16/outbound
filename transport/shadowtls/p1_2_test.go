package shadowtls

import (
	"bytes"
	"context"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"errors"
	"hash"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	tlsx "github.com/daeuniverse/outbound/transport/tls"
)

type testHashWriteConn struct {
	net.Conn
	mu         sync.Mutex
	hmac       hash.Hash
	hasContent bool
	lastSum    [v2HMACSize]byte
	hasLast    bool
}

func newTestHashWriteConn(conn net.Conn, password string) *testHashWriteConn {
	return &testHashWriteConn{Conn: conn, hmac: hmac.New(sha1.New, []byte(password))}
}

func (c *testHashWriteConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, err := c.Conn.Write(p)
	if c.hmac != nil && n > 0 {
		if c.hasContent {
			copy(c.lastSum[:], c.hmac.Sum(nil)[:v2HMACSize])
			c.hasLast = true
		}
		_, _ = c.hmac.Write(p[:n])
		c.hasContent = true
	}
	return n, err
}

func (c *testHashWriteConn) sums() (current [v2HMACSize]byte, previous [v2HMACSize]byte, hasPrev bool, hasContent bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hmac != nil {
		copy(current[:], c.hmac.Sum(nil)[:v2HMACSize])
	}
	return current, c.lastSum, c.hasLast, c.hasContent
}

func startCamoServerOpts(t *testing.T, host string, minVer, maxVer uint16, nextProtos []string, disableTickets bool, alpnSeen chan<- string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	srv := tls.NewListener(ln, &tls.Config{
		Certificates:           []tls.Certificate{selfSignedCert(t, host)},
		MinVersion:             minVer,
		MaxVersion:             maxVer,
		NextProtos:             nextProtos,
		SessionTicketsDisabled: disableTickets,
	})
	go func() {
		for {
			c, err := srv.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok && alpnSeen != nil {
					if err := tc.Handshake(); err == nil {
						select {
						case alpnSeen <- tc.ConnectionState().NegotiatedProtocol:
						default:
						}
					}
				}
				buf := make([]byte, 4096)
				for {
					if _, err := c.Read(buf); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startV2Server(t *testing.T, camoAddr, password string, fail func(string)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveV2(c, camoAddr, password, fail)
		}
	}()
	return ln.Addr().String()
}

func serveV2(client net.Conn, camoAddr, password string, fail func(string)) {
	bail := func(msg string) {
		if fail != nil {
			fail(msg)
		}
		_ = client.Close()
	}
	defer client.Close()

	hello, err := readFrame(client)
	if err != nil {
		bail("read CH: " + err.Error())
		return
	}
	camo, err := net.Dial("tcp", camoAddr)
	if err != nil {
		bail("dial camo: " + err.Error())
		return
	}
	hc := newTestHashWriteConn(client, password)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(hc, camo)
	}()

	if err := writeBuffers(camo, hello); err != nil {
		_ = camo.Close()
		<-done
		bail("write CH: " + err.Error())
		return
	}
	var first []byte
	matched := false
	appCount := 0
	for !matched {
		frame, err := readFrame(client)
		if err != nil {
			_ = camo.Close()
			<-done
			bail("read client frame: " + err.Error())
			return
		}
		if frame[0] == applicationData {
			payload := frame[tlsHeaderSize:]
			cur, prev, hasPrev, hasContent := hc.sums()
			if hasContent && len(payload) >= v2HMACSize {
				if bytes.Equal(payload[:v2HMACSize], cur[:]) || (hasPrev && bytes.Equal(payload[:v2HMACSize], prev[:])) {
					first = append([]byte(nil), payload[v2HMACSize:]...)
					matched = true
					break
				}
			}
			appCount++
		}
		if err := writeBuffers(camo, frame); err != nil {
			_ = camo.Close()
			<-done
			bail("relay to camo: " + err.Error())
			return
		}
		if appCount > 4 {
			_ = camo.Close()
			<-done
			bail("too many unmatched app records")
			return
		}
	}
	_ = camo.Close()
	<-done

	sc := newV2ClientConn(client, [v2HMACSize]byte{})
	sc.hmacSent = true // server does not prepend HMAC
	if len(first) > 0 {
		if _, err := sc.Write(first); err != nil {
			return
		}
	}
	buf := make([]byte, 32768)
	for {
		n, err := sc.Read(buf)
		if n > 0 {
			if _, werr := sc.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func TestV2RoundTripTLS12AndTLS13(t *testing.T) {
	const host = "example.com"
	for _, tc := range []struct {
		name           string
		minVer, maxVer uint16
	}{
		{"TLS12", tls.VersionTLS12, tls.VersionTLS12},
		{"TLS13", tls.VersionTLS13, tls.VersionTLS13},
	} {
		t.Run(tc.name, func(t *testing.T) {
			camoAddr := startCamoServerOpts(t, host, tc.minVer, tc.maxVer, nil, true, nil)
			var mu sync.Mutex
			var reasons []string
			addr := startV2Server(t, camoAddr, "v2-secret", func(r string) {
				mu.Lock()
				reasons = append(reasons, r)
				mu.Unlock()
			})

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			var d net.Dialer
			conn, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			stream, err := NewConn(ctx, conn, Config{
				Password:      "v2-secret",
				Version:       2,
				Sni:           host,
				Fingerprint:   "chrome",
				AllowInsecure: true,
			})
			if err != nil {
				mu.Lock()
				t.Fatalf("v2 handshake: %v; server reasons: %q", err, reasons)
			}
			defer stream.Close()

			// First write larger than maxTLSPlaintext to verify 8-byte HMAC stays within 16384 record cap.
			payload1 := make([]byte, 40000)
			_, _ = crand.Read(payload1)
			if _, err := stream.Write(payload1); err != nil {
				t.Fatalf("write payload1: %v", err)
			}
			got1 := make([]byte, len(payload1))
			readFull(t, stream, got1)
			if !bytes.Equal(got1, payload1) {
				t.Fatal("payload1 echo mismatch")
			}

			payload2 := []byte("second-v2-message")
			if _, err := stream.Write(payload2); err != nil {
				t.Fatalf("write payload2: %v", err)
			}
			got2 := make([]byte, len(payload2))
			readFull(t, stream, got2)
			if !bytes.Equal(got2, payload2) {
				t.Fatal("payload2 echo mismatch")
			}
		})
	}
}

func TestV2WrongPassword(t *testing.T) {
	const host = "example.com"
	camoAddr := startCamoServerOpts(t, host, tls.VersionTLS13, tls.VersionTLS13, nil, true, nil)
	serverRejected := make(chan string, 4)
	addr := startV2Server(t, camoAddr, "right-v2", func(reason string) {
		select {
		case serverRejected <- reason:
		default:
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := NewConn(ctx, conn, Config{
		Password:      "wrong-v2",
		Version:       2,
		Sni:           host,
		AllowInsecure: true,
	})
	if err != nil {
		_ = conn.Close()
		return
	}
	defer stream.Close()
	probe := []byte("probe-wrong-v2-password")
	_, _ = stream.Write(probe)
	// In TLS 1.3, camo replies with an encrypted bad_record_mac alert (record type 23)
	// which v2 cannot distinguish from app data, so verify the payload is NOT echoed
	// and that the v2 server never authenticates the stream.
	_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, len(probe))
	n, _ := stream.Read(buf)
	if n > 0 && bytes.Equal(buf[:n], probe) {
		t.Fatal("wrong v2 password unexpectedly echoed plaintext payload")
	}
	select {
	case <-serverRejected:
	case <-time.After(2 * time.Second):
		// Also accept a silent close after camo disconnects.
	}
}

func TestV2ClientConnEdgeCases(t *testing.T) {
	// Partial header timeout recovery + empty AppData record skip + CloseWrite + Upstream.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var digest [v2HMACSize]byte
	copy(digest[:], "12345678")
	vc := newV2ClientConn(c1, digest)
	if vc.Upstream() != c1 {
		t.Fatalf("Upstream() mismatch")
	}

	// Send first 2 bytes of header, force timeout, then send remaining header + empty record + payload.
	go func() {
		_, _ = c2.Write([]byte{applicationData, 3})
		time.Sleep(80 * time.Millisecond)
		// finish header with length=0 (empty AppData), then real record "ok"
		_, _ = c2.Write([]byte{3, 0, 0, applicationData, 3, 3, 0, 2, 'o', 'k'})
	}()

	_ = c1.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	var out [2]byte
	_, err := vc.Read(out[:])
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected deadline exceeded on partial header, got %v", err)
	}
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(vc, out[:]); err != nil {
		t.Fatalf("ReadFull after partial header timeout: %v", err)
	}
	if string(out[:]) != "ok" {
		t.Fatalf("got %q, want %q", out[:], "ok")
	}

	// Alert record returns error.
	go func() {
		_, _ = c2.Write([]byte{alert, 3, 3, 0, 2, 2, 0})
	}()
	if _, err := vc.Read(out[:]); err == nil {
		t.Fatal("expected error on alert record")
	}

	// Verify CloseWrite forwards to underlying conn.
	cwCalled := false
	mc := &closeWriteMockConn{Conn: c1, onCloseWrite: func() error { cwCalled = true; return nil }}
	vc2 := newV2ClientConn(mc, digest)
	if err := vc2.CloseWrite(); err != nil || !cwCalled {
		t.Fatalf("CloseWrite err=%v called=%v", err, cwCalled)
	}

	// Verify empty first write still emits the 8-byte HMAC prefix inside a TLS AppData record.
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	vc3 := newV2ClientConn(p1, digest)
	frameCh := make(chan []byte, 1)
	go func() {
		f, _ := readFrame(p2)
		frameCh <- f
	}()
	if n, err := vc3.Write(nil); err != nil || n != 0 {
		t.Fatalf("empty first write: n=%d err=%v", n, err)
	}
	f := <-frameCh
	if len(f) != tlsHeaderSize+v2HMACSize || f[0] != applicationData || !bytes.Equal(f[tlsHeaderSize:], digest[:]) {
		t.Fatalf("unexpected empty first write frame: %x", f)
	}

	// Zero-byte Read returns (0, nil) immediately without blocking on record header.
	if n, err := vc3.Read(nil); n != 0 || err != nil {
		t.Fatalf("zero-byte Read: n=%d err=%v", n, err)
	}

	// Close() nudges a blocked concurrent Read via SetReadDeadline.
	r1, r2 := net.Pipe()
	defer r2.Close()
	vc4 := newV2ClientConn(r1, digest)
	readDone := make(chan error, 1)
	go func() {
		var b [8]byte
		_, err := vc4.Read(b[:])
		readDone <- err
	}()
	time.Sleep(15 * time.Millisecond)
	_ = vc4.Close()
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("expected blocked Read to return error on Close")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked Read did not unblock on v2ClientConn.Close")
	}

	// Sticky writeBroken error after write failure.
	if _, err := vc4.Write([]byte("after-close")); err == nil {
		t.Fatal("expected write error after close")
	}
	if _, err := vc4.Write([]byte("after-close-2")); err == nil {
		t.Fatal("expected sticky write error after close")
	}
}

func TestALPNInsertedWhenPresetOmitsExtensionAndFragmentEdgeCases(t *testing.T) {
	const host = "example.com"
	for _, version := range []int{2, 3} {
		t.Run("randomizednoalpn_v"+string(rune('0'+version)), func(t *testing.T) {
			alpnCh := make(chan string, 1)
			camoAddr := startCamoServerOpts(t, host, tls.VersionTLS12, tls.VersionTLS13, []string{"h2", "http/1.1"}, true, alpnCh)
			var addr string
			if version == 2 {
				addr = startV2Server(t, camoAddr, "alpn-pw", nil)
			} else {
				addr = startV3Server(t, camoAddr, []User{{Name: "u", Password: "alpn-pw"}}, []byte("ok"))
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var d net.Dialer
			raw, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			stream, err := NewConn(ctx, raw, Config{
				Password:      "alpn-pw",
				Version:       version,
				Sni:           host,
				Fingerprint:   "randomizednoalpn",
				ALPN:          []string{"h2"},
				AllowInsecure: true,
			})
			if err != nil {
				_ = raw.Close()
				t.Fatalf("v%d randomizednoalpn+ALPN handshake: %v", version, err)
			}
			defer stream.Close()
			select {
			case got := <-alpnCh:
				if got != "h2" {
					t.Fatalf("camo negotiated ALPN %q, want %q", got, "h2")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for camo ALPN")
			}
		})
	}

	// handshakeFragmentConn advances by n on short writes and skips non-ClientHello records.
	t.Run("short_write_and_non_client_hello", func(t *testing.T) {
		var buf bytes.Buffer
		fc := &handshakeFragmentConn{
			Conn: &shortWriteConn{dst: &buf, maxWrite: 2},
			fc:   tlsx.FragmentConfig{Enabled: true, MinLength: 4, MaxLength: 4},
		}
		ch := []byte{handshake, 3, 1, 0, 5, clientHello, 1, 2, 3, 4}
		if n, err := fc.Write(ch); err != nil || n != len(ch) {
			t.Fatalf("short write ClientHello: n=%d err=%v", n, err)
		}
		if !bytes.Equal(buf.Bytes(), ch) {
			t.Fatalf("ClientHello bytes lost on short write: got %x want %x", buf.Bytes(), ch)
		}
		sw := &countingSingleWriteConn{}
		fc2 := &handshakeFragmentConn{
			Conn: sw,
			fc:   tlsx.FragmentConfig{Enabled: true, MinLength: 2, MaxLength: 2},
		}
		cke := []byte{handshake, 3, 3, 0, 4, 16, 1, 2, 3} // ClientKeyExchange (type 16)
		if _, err := fc2.Write(cke); err != nil {
			t.Fatal(err)
		}
		if sw.writes != 1 {
			t.Fatalf("non-ClientHello record split into %d writes, want 1", sw.writes)
		}
	})

	// Unescaped colon in password and IPv6 host literal.
	t.Run("link_colon_password_and_ipv6", func(t *testing.T) {
		cfg, err := ParseURL("shadowtls://user:pass@[::1]:8443?version=3&sni=example.com")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Password != "user:pass" || cfg.Host != "[::1]:8443" {
			t.Fatalf("unexpected cfg: %+v", cfg)
		}
		reparsed, err := ParseURL(cfg.ExportToURL())
		if err != nil || reparsed.Password != "user:pass" || reparsed.Host != "[::1]:8443" {
			t.Fatalf("round-trip failed: %+v err=%v", reparsed, err)
		}
	})
}

type shortWriteConn struct {
	net.Conn
	dst      *bytes.Buffer
	maxWrite int
}

func (c *shortWriteConn) Write(p []byte) (int, error) {
	if len(p) > c.maxWrite {
		p = p[:c.maxWrite]
	}
	return c.dst.Write(p)
}

type countingSingleWriteConn struct {
	net.Conn
	writes int
}

func (c *countingSingleWriteConn) Write(p []byte) (int, error) {
	c.writes++
	return len(p), nil
}

type closeWriteMockConn struct {
	net.Conn
	onCloseWrite func() error
}

func (c *closeWriteMockConn) CloseWrite() error { return c.onCloseWrite() }

func TestV3StrictModeALPNAndFragment(t *testing.T) {
	const host = "example.com"
	users := []User{{Name: "u", Password: "strict-password"}}

	t.Run("strict mode rejects TLS 1.2 camo", func(t *testing.T) {
		camoAddr := startCamoServerOpts(t, host, tls.VersionTLS12, tls.VersionTLS12, nil, true, nil)
		addr := startV3Server(t, camoAddr, users, []byte("hi"))
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, err = NewConn(ctx, conn, Config{
			Password:      "strict-password",
			Version:       3,
			Sni:           host,
			AllowInsecure: true,
			StrictMode:    true,
		})
		if err == nil || !strings.Contains(err.Error(), "TLS 1.3 is not supported") {
			t.Fatalf("expected strict mode TLS 1.3 error, got %v", err)
		}
	})

	t.Run("strict mode ALPN and fragment pass on TLS 1.3 camo", func(t *testing.T) {
		alpnCh := make(chan string, 1)
		camoAddr := startCamoServerOpts(t, host, tls.VersionTLS13, tls.VersionTLS13, []string{"custom-alpn", "http/1.1"}, false, alpnCh)
		addr := startV3Server(t, camoAddr, users, []byte("ok"))

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var d net.Dialer
		raw, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		var firstWrite atomic.Int64
		wrapped := &countingFirstWriteConn{Conn: raw, firstWrite: &firstWrite}
		frag, err := tlsx.ParseFragmentConfig(true, &dialer.ExtraOption{
			TlsFragment:         true,
			TlsFragmentLength:   "10-20",
			TlsFragmentInterval: "0-1",
		})
		if err != nil {
			t.Fatal(err)
		}
		stream, err := NewConn(ctx, wrapped, Config{
			Password:      "strict-password",
			Version:       3,
			Sni:           host,
			Fingerprint:   "chrome",
			ALPN:          []string{"custom-alpn"},
			AllowInsecure: true,
			StrictMode:    true,
			Fragment:      frag,
		})
		if err != nil {
			_ = raw.Close()
			t.Fatalf("v3 strict+ALPN+fragment handshake: %v", err)
		}
		defer stream.Close()

		if got := firstWrite.Load(); got <= 0 || got > 20 {
			t.Fatalf("expected fragmented first write <= 20 bytes, got %d", got)
		}
		select {
		case gotALPN := <-alpnCh:
			if gotALPN != "custom-alpn" {
				t.Fatalf("camo negotiated ALPN %q, want %q", gotALPN, "custom-alpn")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for camo ALPN")
		}

		msg := []byte("v3-fragment-alpn-echo")
		if _, err := stream.Write(msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		readFull(t, stream, got)
		if !bytes.Equal(got, msg) {
			t.Fatalf("echo mismatch: got %q want %q", got, msg)
		}
	})
}

type countingFirstWriteConn struct {
	net.Conn
	firstWrite *atomic.Int64
}

func (c *countingFirstWriteConn) Write(p []byte) (int, error) {
	c.firstWrite.CompareAndSwap(0, int64(len(p)))
	return c.Conn.Write(p)
}

type stubUDPParent struct {
	netproxy.Dialer
	udpDialed    bool
	packetListen bool
}

func (s *stubUDPParent) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network == "udp" {
		s.udpDialed = true
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	return nil, errors.New("unexpected network")
}

func (s *stubUDPParent) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	s.packetListen = true
	return net.ListenPacket("udp", "127.0.0.1:0")
}

func TestDialerPassthroughUDP(t *testing.T) {
	parent := &stubUDPParent{}
	dNo, err := NewDialer(parent, "127.0.0.1:443", Config{Password: "pw", Version: 3, PassthroughUdp: false})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dNo.DialContext(context.Background(), "udp", "1.1.1.1:53"); !errors.Is(err, netproxy.UnsupportedTunnelTypeError) {
		t.Fatalf("expected UnsupportedTunnelTypeError, got %v", err)
	}
	if _, err := dNo.ListenPacket(context.Background(), "1.1.1.1:53"); !errors.Is(err, netproxy.UnsupportedTunnelTypeError) {
		t.Fatalf("expected UnsupportedTunnelTypeError, got %v", err)
	}

	dYes, err := NewDialer(parent, "127.0.0.1:443", Config{Password: "pw", Version: 2, PassthroughUdp: true})
	if err != nil {
		t.Fatal(err)
	}
	c, err := dYes.DialContext(context.Background(), "udp", "1.1.1.1:53")
	if err != nil || !parent.udpDialed {
		t.Fatalf("DialContext udp passthrough err=%v dialed=%v", err, parent.udpDialed)
	}
	_ = c.Close()
	pc, err := dYes.ListenPacket(context.Background(), "1.1.1.1:53")
	if err != nil || !parent.packetListen {
		t.Fatalf("ListenPacket passthrough err=%v listened=%v", err, parent.packetListen)
	}
	_ = pc.Close()
}

func TestShadowTLSLinkParseExportAndRegister(t *testing.T) {
	raw := "shadow-tls://secret%21@127.0.0.1:8443?version=3&sni=cdn.example.com&fp=firefox_120&alpn=h2,http/1.1&allowInsecure=1&strict=1&passthroughUdp=1#my-stls"
	cfg, err := ParseURL(raw)
	if err != nil {
		t.Fatalf("ParseURL: %v", err)
	}
	if cfg.Password != "secret!" || cfg.Host != "127.0.0.1:8443" || cfg.Version != 3 ||
		cfg.Sni != "cdn.example.com" || cfg.Fingerprint != "firefox_120" ||
		!slices.Equal(cfg.ALPN, []string{"h2", "http/1.1"}) ||
		!cfg.AllowInsecure || !cfg.StrictMode || !cfg.PassthroughUdp || cfg.Name != "my-stls" {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	exported := cfg.ExportToURL()
	reparsed, err := ParseURL(exported)
	if err != nil {
		t.Fatalf("re-parse %q: %v", exported, err)
	}
	if reparsed.Password != cfg.Password || reparsed.Host != cfg.Host || reparsed.Version != cfg.Version ||
		reparsed.Sni != cfg.Sni || reparsed.Fingerprint != cfg.Fingerprint ||
		!slices.Equal(reparsed.ALPN, cfg.ALPN) ||
		reparsed.AllowInsecure != cfg.AllowInsecure || reparsed.StrictMode != cfg.StrictMode ||
		reparsed.PassthroughUdp != cfg.PassthroughUdp || reparsed.Name != cfg.Name {
		t.Fatalf("round-trip mismatch: got %+v want %+v", reparsed, cfg)
	}

	// Default version 3, password query alias, host fallback for SNI.
	cfg2, err := ParseURL("shadowtls://127.0.0.1:443?pass=p2&peer=peer.example")
	if err != nil {
		t.Fatalf("ParseURL query alias: %v", err)
	}
	if cfg2.Password != "p2" || cfg2.Version != 3 || cfg2.Sni != "peer.example" {
		t.Fatalf("unexpected alias config: %+v", cfg2)
	}

	// Validation errors.
	for _, bad := range []string{
		"http://pw@127.0.0.1:443",
		"shadowtls://pw@127.0.0.1",
		"shadowtls://pw@127.0.0.1:99999",
		"shadowtls://127.0.0.1:443",
		"shadowtls://pw@127.0.0.1:443?version=1",
		"shadowtls://pw@127.0.0.1:443?fp=not-a-browser",
	} {
		if _, err := ParseURL(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}

	// Registration via dialer.NewFromLink.
	ds, prop, err := dialer.NewFromLink(raw)
	if err != nil {
		t.Fatalf("NewFromLink: %v", err)
	}
	if len(ds) != 1 || prop.Protocol != "shadowtls" || prop.Address != "127.0.0.1:8443" {
		t.Fatalf("unexpected NewFromLink result: len=%d prop=%+v", len(ds), prop)
	}
	d, err := ds[0].Dialer(&dialer.ExtraOption{
		UtlsImitate:         "chrome",
		TlsFragment:         true,
		TlsFragmentLength:   "10-20",
		TlsFragmentInterval: "1-2",
	}, &stubUDPParent{})
	if err != nil {
		t.Fatalf("Dialer: %v", err)
	}
	sd, ok := d.(*Dialer)
	if !ok {
		t.Fatalf("expected *Dialer, got %T", d)
	}
	if !sd.cfg.PassthroughUdp || !sd.cfg.StrictMode || sd.cfg.Fingerprint != "firefox_120" {
		t.Fatalf("unexpected dialer cfg: %+v", sd.cfg)
	}
}
