package shadowsocks

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/direct"
	ssproto "github.com/daeuniverse/outbound/protocol/shadowsocks"
	"github.com/daeuniverse/outbound/protocol/uot"
	"github.com/daeuniverse/outbound/transport/shadowtls"
)

func TestSip003ShadowTLSParseAndRoundTrip(t *testing.T) {
	raw := "shadowtls;sni=cdn.example.com;pass=pw123;v=3;fp=chrome_133;alpn=h2,http/1.1;strict;insecure"
	s := ParseSip003(raw)
	if s.Name != "shadow-tls" {
		t.Fatalf("Name = %q, want shadow-tls", s.Name)
	}
	if s.Opts.Host != "cdn.example.com" || s.Opts.Password != "pw123" || s.Opts.Version != "3" ||
		s.Opts.Fingerprint != "chrome_133" || s.Opts.Alpn != "h2,http/1.1" || !s.Opts.Strict || !s.Opts.AllowInsecure {
		t.Fatalf("unexpected opts: %+v", s.Opts)
	}
	exported := s.String()
	again := ParseSip003(exported)
	if again.Name != s.Name || again.Opts != s.Opts {
		t.Fatalf("round trip mismatch: got %+v want %+v (str=%q)", again, s, exported)
	}

	// Verify ExportToURL round-trip preserves shadow-tls plugin.
	link := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:sspw")) + "@example.com:8388?plugin=" +
		"shadow-tls%3Bhost%3Dcdn.example.com%3Bpassword%3Dstlspw%3Bversion%3D3%3Bstrict%3D1#stls-ss"
	ss, err := ParseSSURL(link)
	if err != nil {
		t.Fatalf("ParseSSURL: %v", err)
	}
	if ss.UDP {
		t.Fatal("expected UDP=false without uot=1")
	}
	reparsed, err := ParseSSURL(ss.ExportToURL())
	if err != nil {
		t.Fatalf("re-parse ExportToURL: %v", err)
	}
	if reparsed.Plugin.Name != "shadow-tls" || reparsed.Plugin.Opts != ss.Plugin.Opts {
		t.Fatalf("URL round-trip mismatch: got %+v want %+v", reparsed.Plugin, ss.Plugin)
	}

	// Validation: missing password or invalid version fails in Dialer().
	for _, plugin := range []string{
		"shadow-tls;host=example.com;version=3",
		"shadow-tls;host=example.com;password=pw;version=abc",
		"shadow-tls;host=example.com;password=pw;version=1",
	} {
		bad := &Shadowsocks{Server: "example.com", Port: 8388, Cipher: "aes-128-gcm", Password: "pw", Plugin: ParseSip003(plugin)}
		if _, err := bad.Dialer(nil, direct.Direct); err == nil {
			t.Fatalf("expected error for %q", plugin)
		}
	}

	// Default version is 2 when omitted.
	def := &Shadowsocks{
		Server:   "example.com",
		Port:     8388,
		Cipher:   "aes-128-gcm",
		Password: "pw",
		Plugin:   ParseSip003("shadow-tls;host=example.com;password=stlspw"),
	}
	d, err := def.Dialer(nil, direct.Direct)
	if err != nil {
		t.Fatalf("default version Dialer: %v", err)
	}
	ssd, ok := d.(*ssproto.Dialer)
	if !ok {
		t.Fatalf("expected *shadowsocks.Dialer, got %T", d)
	}
	if _, ok := ssd.ParentDialer.(*shadowtls.Dialer); !ok {
		t.Fatalf("expected *shadowtls.Dialer parent, got %T", ssd.ParentDialer)
	}

	// With uot=1, wraps with *uot.Dialer -> *shadowsocks.Dialer -> *shadowtls.Dialer.
	uLink := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:sspw")) + "@example.com:8388?plugin=" +
		"shadow-tls%3Bhost%3Dcdn.example.com%3Bpassword%3Dstlspw%3Bversion%3D3%3Bstrict%3D1&uot=1#stls-ss"
	uSS, err := ParseSSURL(uLink)
	if err != nil {
		t.Fatal(err)
	}
	if !uSS.UoT || !uSS.UDP {
		t.Fatal("expected UoT=true and UDP=true with uot=1")
	}
	ud, err := uSS.Dialer(nil, direct.Direct)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ud.(*uot.Dialer); !ok {
		t.Fatalf("expected *uot.Dialer, got %T", ud)
	}

	// Base64 password containing '=' and IPv6 host literal round-trip cleanly.
	b64pw := "YWJjZA=="
	ipv6Raw := "shadow-tls;host=cdn.example.com;password=" + b64pw + ";version=3"
	ipv6Link := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:sspw")) +
		"@[::1]:8388?plugin=" + ipv6Raw
	parsedV6, err := ParseSSURL(ipv6Link)
	if err != nil {
		t.Fatalf("ParseSSURL IPv6+b64: %v", err)
	}
	if parsedV6.Server != "::1" || parsedV6.Port != 8388 || parsedV6.Plugin.Opts.Password != b64pw {
		t.Fatalf("unexpected IPv6+b64 parse: %+v", parsedV6)
	}
	reparsedV6, err := ParseSSURL(parsedV6.ExportToURL())
	if err != nil || reparsedV6.Server != "::1" || reparsedV6.Plugin.Opts.Password != b64pw {
		t.Fatalf("IPv6+b64 round-trip failed: %+v err=%v", reparsedV6, err)
	}
}

func startSSCamo(t *testing.T, host string) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	srv := tls.NewListener(ln, &tls.Config{
		Certificates:           []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	})
	go func() {
		for {
			c, err := srv.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func readTLSFrame(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[3:]))
	f := make([]byte, 5+n)
	copy(f, hdr[:])
	if _, err := io.ReadFull(r, f[5:]); err != nil {
		return nil, err
	}
	return f, nil
}

func startMinimalSTLSProxy(t *testing.T, version int, camoAddr, password string, handle func(net.Conn)) string {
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
			go func(client net.Conn) {
				defer client.Close()
				if version == 2 {
					serveSTLSv2Conn(client, camoAddr, password, handle)
				} else {
					serveSTLSv3Conn(client, camoAddr, password, handle)
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

type simpleHashWriter struct {
	net.Conn
	mu   sync.Mutex
	h    *hashState
	pass string
}

type hashState struct {
	sum   [8]byte
	prev  [8]byte
	has   bool
	hasP  bool
	macFn interface {
		Write([]byte) (int, error)
		Sum([]byte) []byte
	}
}

func (w *simpleHashWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.Conn.Write(p)
	if n > 0 {
		if w.h.has {
			w.h.prev = w.h.sum
			w.h.hasP = true
		}
		_, _ = w.h.macFn.Write(p[:n])
		copy(w.h.sum[:], w.h.macFn.Sum(nil)[:8])
		w.h.has = true
	}
	return n, err
}

func serveSTLSv2Conn(client net.Conn, camoAddr, password string, handle func(net.Conn)) {
	ch, err := readTLSFrame(client)
	if err != nil {
		return
	}
	camo, err := net.Dial("tcp", camoAddr)
	if err != nil {
		return
	}
	hw := &simpleHashWriter{
		Conn: client,
		h:    &hashState{macFn: hmac.New(sha1.New, []byte(password))},
		pass: password,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(hw, camo)
	}()
	if _, err := camo.Write(ch); err != nil {
		_ = camo.Close()
		<-done
		return
	}
	var first []byte
	for {
		f, err := readTLSFrame(client)
		if err != nil {
			_ = camo.Close()
			<-done
			return
		}
		if f[0] == 23 {
			hw.mu.Lock()
			cur, prev, has, hasP := hw.h.sum, hw.h.prev, hw.h.has, hw.h.hasP
			hw.mu.Unlock()
			payload := f[5:]
			if has && len(payload) >= 8 && (bytes.Equal(payload[:8], cur[:]) || (hasP && bytes.Equal(payload[:8], prev[:]))) {
				first = append([]byte(nil), payload[8:]...)
				break
			}
		}
		if _, err := camo.Write(f); err != nil {
			_ = camo.Close()
			<-done
			return
		}
	}
	_ = camo.Close()
	<-done
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		handle(b)
	}()
	defer a.Close()
	go func() {
		if len(first) > 0 {
			if _, err := a.Write(first); err != nil {
				_ = a.Close()
				return
			}
		}
		for {
			f, err := readTLSFrame(client)
			if err != nil {
				_ = a.Close()
				return
			}
			if f[0] != 23 {
				_ = a.Close()
				return
			}
			if _, err := a.Write(f[5:]); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 16384)
	for {
		n, err := a.Read(buf)
		if n > 0 {
			var hdr [5]byte
			hdr[0], hdr[1], hdr[2] = 23, 3, 3
			binary.BigEndian.PutUint16(hdr[3:], uint16(n))
			bufs := net.Buffers{hdr[:], buf[:n]}
			if _, werr := bufs.WriteTo(client); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func serveSTLSv3Conn(client net.Conn, camoAddr, password string, handle func(net.Conn)) {
	ch, err := readTLSFrame(client)
	if err != nil {
		return
	}
	camo, err := net.Dial("tcp", camoAddr)
	if err != nil {
		return
	}
	if _, err := camo.Write(ch); err != nil {
		_ = camo.Close()
		return
	}
	sh, err := readTLSFrame(camo)
	if err != nil || len(sh) < 43 {
		_ = camo.Close()
		return
	}
	sr := append([]byte(nil), sh[11:43]...)
	if _, err := client.Write(sh); err != nil {
		_ = camo.Close()
		return
	}
	hs := hmac.New(sha1.New, []byte(password))
	hs.Write(sr)
	kh := sha256.New()
	kh.Write([]byte(password))
	kh.Write(sr)
	key := kh.Sum(nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			f, err := readTLSFrame(camo)
			if err != nil {
				return
			}
			if f[0] != 23 {
				if _, err := client.Write(f); err != nil {
					return
				}
				continue
			}
			payload := f[5:]
			for i := range payload {
				payload[i] ^= key[i%len(key)]
			}
			hs.Write(payload)
			tag := hs.Sum(nil)[:4]
			binary.BigEndian.PutUint16(f[3:5], uint16(len(payload)+4))
			bufs := net.Buffers{f[:5], tag, payload}
			if _, err := bufs.WriteTo(client); err != nil {
				return
			}
		}
	}()
	hC := hmac.New(sha1.New, []byte(password))
	var first []byte
	for {
		f, err := readTLSFrame(client)
		if err != nil {
			_ = camo.Close()
			<-done
			return
		}
		if f[0] == 23 && len(f) > 9 {
			hC.Reset()
			hC.Write(sr)
			hC.Write([]byte{'C'})
			hC.Write(f[9:])
			tag := hC.Sum(nil)[:4]
			if hmac.Equal(tag, f[5:9]) {
				hC.Write(tag)
				first = append([]byte(nil), f[9:]...)
				break
			}
		}
		if _, err := camo.Write(f); err != nil {
			_ = camo.Close()
			<-done
			return
		}
	}
	_ = camo.Close()
	<-done
	hS := hmac.New(sha1.New, []byte(password))
	hS.Write(sr)
	hS.Write([]byte{'S'})
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		handle(b)
	}()
	defer a.Close()
	go func() {
		if len(first) > 0 {
			if _, err := a.Write(first); err != nil {
				_ = a.Close()
				return
			}
		}
		for {
			f, err := readTLSFrame(client)
			if err != nil || f[0] != 23 || len(f) < 9 {
				_ = a.Close()
				return
			}
			hC.Write(f[9:])
			tag := hC.Sum(nil)[:4]
			hC.Write(tag)
			if !hmac.Equal(tag, f[5:9]) {
				_ = a.Close()
				return
			}
			if _, err := a.Write(f[9:]); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 16384)
	for {
		n, err := a.Read(buf)
		if n > 0 {
			hS.Write(buf[:n])
			tag := hS.Sum(nil)[:4]
			hS.Write(tag)
			var hdr [9]byte
			hdr[0], hdr[1], hdr[2] = 23, 3, 3
			binary.BigEndian.PutUint16(hdr[3:5], uint16(n+4))
			copy(hdr[5:9], tag)
			bufs := net.Buffers{hdr[:], buf[:n]}
			if _, werr := bufs.WriteTo(client); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func serveSSAEADEcho(conn net.Conn, method, password string) {
	conf := ciphers.AeadCiphersConf[method]
	masterKey := common.EVPBytesToKey(password, conf.KeyLen)
	salt := make([]byte, conf.SaltLen)
	if _, err := io.ReadFull(conn, salt); err != nil {
		return
	}
	rc, err := ssproto.CreateCipher(masterKey, salt, conf)
	if err != nil {
		return
	}
	var rsalt [32]byte
	_, _ = rand.Read(rsalt[:conf.SaltLen])
	wc, err := ssproto.CreateCipher(masterKey, rsalt[:conf.SaltLen], conf)
	if err != nil {
		return
	}
	if _, err := conn.Write(rsalt[:conf.SaltLen]); err != nil {
		return
	}
	rn := make([]byte, conf.NonceLen)
	wn := make([]byte, conf.NonceLen)
	lenBuf := make([]byte, 2+conf.TagLen)
	headerSkipped := false
	for {
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return
		}
		lp, err := rc.Open(lenBuf[:0], rn, lenBuf, nil)
		if err != nil {
			return
		}
		common.BytesIncLittleEndian(rn)
		plen := int(binary.BigEndian.Uint16(lp))
		pbuf := make([]byte, plen+conf.TagLen)
		if _, err := io.ReadFull(conn, pbuf); err != nil {
			return
		}
		plain, err := rc.Open(pbuf[:0], rn, pbuf, nil)
		if err != nil {
			return
		}
		common.BytesIncLittleEndian(rn)
		if !headerSkipped {
			// Skip SOCKS5 IPv4 addr: 1 + 4 + 2 = 7 bytes.
			if len(plain) < 7 {
				return
			}
			plain = plain[7:]
			headerSkipped = true
		}
		if len(plain) == 0 {
			continue
		}
		var rawLen [2]byte
		binary.BigEndian.PutUint16(rawLen[:], uint16(len(plain)))
		clen := wc.Seal(nil, wn, rawLen[:], nil)
		common.BytesIncLittleEndian(wn)
		cpay := wc.Seal(nil, wn, plain, nil)
		common.BytesIncLittleEndian(wn)
		bufs := net.Buffers{clen, cpay}
		if _, err := bufs.WriteTo(conn); err != nil {
			return
		}
	}
}

func TestShadowsocksShadowTLSPluginAndChainE2E(t *testing.T) {
	const (
		host   = "example.com"
		stlsPW = "stls-e2e-pw"
		ssPW   = "ss-e2e-pw"
		method = "aes-128-gcm"
	)
	camoAddr := startSSCamo(t, host)
	for _, version := range []int{2, 3} {
		t.Run("plugin_v"+string(rune('0'+version)), func(t *testing.T) {
			srvAddr := startMinimalSTLSProxy(t, version, camoAddr, stlsPW, func(c net.Conn) {
				serveSSAEADEcho(c, method, ssPW)
			})
			userInfo := base64.RawURLEncoding.EncodeToString([]byte(method + ":" + ssPW))
			link := "ss://" + userInfo + "@" + srvAddr + "?plugin=shadow-tls%3Bhost%3D" + host +
				"%3Bpassword%3D" + stlsPW + "%3Bversion%3D" + string(rune('0'+version)) + "%3BallowInsecure%3D1"
			ds, _, err := dialer.NewFromLink(link)
			if err != nil {
				t.Fatalf("NewFromLink: %v", err)
			}
			d, err := ds[0].Dialer(&dialer.ExtraOption{}, direct.Direct)
			if err != nil {
				t.Fatalf("Dialer: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			conn, err := d.DialContext(ctx, "tcp", "1.2.3.4:80")
			if err != nil {
				t.Fatalf("DialContext: %v", err)
			}
			defer conn.Close()
			msg := []byte("hello-ss-over-shadowtls")
			if _, err := conn.Write(msg); err != nil {
				t.Fatalf("Write: %v", err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("ReadFull: %v", err)
			}
			if !bytes.Equal(got, msg) {
				t.Fatalf("got %q, want %q", got, msg)
			}
		})
	}

	t.Run("chain_v3", func(t *testing.T) {
		srvAddr := startMinimalSTLSProxy(t, 3, camoAddr, stlsPW, func(c net.Conn) {
			serveSSAEADEcho(c, method, ssPW)
		})
		userInfo := base64.RawURLEncoding.EncodeToString([]byte(method + ":" + ssPW))
		link := "shadowtls://" + stlsPW + "@" + srvAddr + "?version=3&sni=" + host + "&allowInsecure=1 -> ss://" + userInfo + "@" + srvAddr
		ds, prop, err := dialer.NewFromLink(link)
		if err != nil {
			t.Fatalf("NewFromLink: %v", err)
		}
		if prop.Protocol != "shadowtls->shadowsocks" {
			t.Fatalf("Protocol = %q", prop.Protocol)
		}
		var cur netproxy.Dialer = direct.Direct
		for _, hop := range ds {
			cur, err = hop.Dialer(&dialer.ExtraOption{}, cur)
			if err != nil {
				t.Fatalf("hop Dialer: %v", err)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := cur.DialContext(ctx, "tcp", "1.2.3.4:80")
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		defer conn.Close()
		msg := []byte("hello-chained-ss")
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
	})

	// Sanity check: ShadowTLS plugin passes UDP through direct parent (non-UnsupportedTunnelTypeError).
	ssUDP := &Shadowsocks{
		Server:   "127.0.0.1",
		Port:     8388,
		Cipher:   method,
		Password: ssPW,
		Plugin:   ParseSip003("shadow-tls;host=example.com;password=" + stlsPW + ";version=3"),
	}
	d, err := ssUDP.Dialer(nil, direct.Direct)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := d.ListenPacket(context.Background(), "1.2.3.4:53")
	if errors.Is(err, netproxy.UnsupportedTunnelTypeError) {
		t.Fatal("shadow-tls plugin should pass UDP through to parent dialer")
	}
	if err == nil {
		_ = pc.Close()
	}
}
