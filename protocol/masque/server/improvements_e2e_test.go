package server_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/pool"
	masque "github.com/daeuniverse/outbound/protocol/masque"
	"github.com/daeuniverse/outbound/protocol/masque/server"
	"golang.org/x/net/http2"
)

func bindSamePort(t *testing.T) (net.Listener, *net.UDPConn, string) {
	t.Helper()
	for i := 0; i < 16; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port})
		if err != nil {
			_ = ln.Close()
			continue
		}
		return ln, pc, ln.Addr().String()
	}
	t.Fatal("failed to bind TCP and UDP on the same loopback port")
	return nil, nil, ""
}

func TestServeTCPRequiresCertificate(t *testing.T) {
	srv, err := server.New(server.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := srv.ServeTCP(ln); err == nil {
		t.Fatal("ServeTCP succeeded without a certificate")
	}
}

func TestDefaultMaxIncomingStreamsAllowsOver100(t *testing.T) {
	srv, err := server.New(server.Config{
		Certificate: cert(t),
		AllowTarget: func(string, netip.AddrPort) error { return nil },
		// MaxIncomingStreams intentionally left at zero to test server default.
	})
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(pc) }()
	t.Cleanup(func() { _ = srv.Close() })

	target := startHoldingTCPTarget(t)
	c := newClient(t, pc.LocalAddr().String(), masque.WithStrictConnect())

	const numStreams = 120
	conns := make([]net.Conn, numStreams)
	defer func() {
		for _, conn := range conns {
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for i := 0; i < numStreams; i++ {
		conn, err := c.DialContext(ctx, "tcp", target)
		if err != nil {
			t.Fatalf("stream %d failed (default MaxIncomingStreams should exceed 100): %v", i, err)
		}
		conns[i] = conn
	}
}

type streamingResponseWriter struct {
	mu      sync.Mutex
	header  http.Header
	code    int
	wroteH  bool
	w       *io.PipeWriter
	started chan struct{}
	once    sync.Once
}

func newStreamingResponseWriter(pw *io.PipeWriter) *streamingResponseWriter {
	return &streamingResponseWriter{
		header:  make(http.Header),
		w:       pw,
		started: make(chan struct{}),
	}
}

func (rw *streamingResponseWriter) Header() http.Header { return rw.header }

func (rw *streamingResponseWriter) WriteHeader(code int) {
	rw.mu.Lock()
	if !rw.wroteH {
		rw.code = code
		rw.wroteH = true
		rw.once.Do(func() { close(rw.started) })
	}
	rw.mu.Unlock()
}

func (rw *streamingResponseWriter) status() int {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	return rw.code
}

func (rw *streamingResponseWriter) Write(p []byte) (int, error) {
	rw.WriteHeader(http.StatusOK)
	return rw.w.Write(p)
}

func (rw *streamingResponseWriter) Flush() {
	rw.WriteHeader(http.StatusOK)
}

func (rw *streamingResponseWriter) SetWriteDeadline(t time.Time) error {
	if !t.IsZero() && t.Before(time.Now()) {
		return rw.w.CloseWithError(net.ErrClosed)
	}
	return nil
}

func TestSamePortFallbackH3H2H1(t *testing.T) {
	var allowCalls atomic.Int32
	srv, err := server.New(server.Config{
		Certificate: cert(t),
		Users:       map[string]string{"alice": "secret"},
		AllowTarget: func(string, netip.AddrPort) error {
			allowCalls.Add(1)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, pc, addr := bindSamePort(t)
	go func() { _ = srv.Serve(pc) }()
	go func() { _ = srv.ServeTCP(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	tcpTarget := startTCPEcho(t)
	udpTarget := startUDPEcho(t)
	authHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:secret"))

	t.Run("h3_tcp_and_udp", func(t *testing.T) {
		c := newClient(t, addr, masque.WithBasicAuth("alice", "secret"))
		conn, err := c.DialContext(context.Background(), "tcp", tcpTarget)
		if err != nil {
			t.Fatalf("h3 tcp dial: %v", err)
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("h3-tcp")); err != nil {
			t.Fatal(err)
		}
		if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(conn)
		if err != nil || string(got) != "h3-tcp" {
			t.Fatalf("h3 tcp echo = (%q, %v)", got, err)
		}

		pc, err := c.ListenPacket(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := pc.WriteTo([]byte("h3-udp"), udpTarget); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 128)
		n, _, err := pc.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "h3-udp" {
			t.Fatalf("h3 udp echo = (%q, %v)", buf[:n], err)
		}
	})

	t.Run("h2_connect_and_auth_stealth", func(t *testing.T) {
		tr := &http2.Transport{
			TLSClientConfig: &tls.Config{
				ServerName:         "masque.test",
				InsecureSkipVerify: true,
				NextProtos:         []string{"h2"},
			},
		}
		defer tr.CloseIdleConnections()
		hc := &http.Client{Transport: tr, Timeout: 5 * time.Second}

		// Plain GET / must return 405 without leaking Proxy-Authenticate.
		getResp, err := hc.Get("https://" + addr + "/")
		if err != nil {
			t.Fatalf("h2 GET /: %v", err)
		}
		_ = getResp.Body.Close()
		if getResp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("h2 GET status = %d, want 405", getResp.StatusCode)
		}
		if pa := getResp.Header.Get("Proxy-Authenticate"); pa != "" {
			t.Fatalf("h2 GET leaked Proxy-Authenticate: %q", pa)
		}

		// Unauthenticated CONNECT must return 407 with Proxy-Authenticate.
		unauthReq := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Scheme: "https", Host: addr},
			Host:   tcpTarget,
			Header: make(http.Header),
		}
		unauthResp, err := hc.Do(unauthReq)
		if err != nil {
			t.Fatalf("h2 unauth CONNECT: %v", err)
		}
		_ = unauthResp.Body.Close()
		if unauthResp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("h2 unauth CONNECT status = %d, want 407", unauthResp.StatusCode)
		}
		if unauthResp.Header.Get("Proxy-Authenticate") != `Basic realm="masque"` {
			t.Fatalf("h2 Proxy-Authenticate = %q", unauthResp.Header.Get("Proxy-Authenticate"))
		}

		// Authenticated CONNECT echoes TCP stream and honors half-close.
		pr, pw := io.Pipe()
		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Scheme: "https", Host: addr},
			Host:   tcpTarget,
			Header: http.Header{"Proxy-Authorization": []string{authHeader}},
			Body:   pr,
		}
		resp, err := hc.Do(req)
		if err != nil {
			_ = pw.Close()
			t.Fatalf("h2 CONNECT: %v", err)
		}
		defer resp.Body.Close()
		if resp.ProtoMajor != 2 {
			t.Fatalf("expected HTTP/2, got %s", resp.Proto)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("h2 CONNECT status = %d, want 200", resp.StatusCode)
		}
		go func() {
			_, _ = pw.Write([]byte("h2-tunnel"))
			_ = pw.Close()
		}()
		got, err := io.ReadAll(resp.Body)
		if err != nil || string(got) != "h2-tunnel" {
			t.Fatalf("h2 echo = (%q, %v)", got, err)
		}
	})

	t.Run("h1_connect_pipelined_and_half_close", func(t *testing.T) {
		conn, err := tls.Dial("tcp", addr, &tls.Config{
			ServerName:         "masque.test",
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"},
		})
		if err != nil {
			t.Fatalf("h1 tls dial: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		rawReq := fmt.Sprintf(
			"CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\nearly-",
			tcpTarget, tcpTarget, authHeader,
		)
		if _, err := conn.Write([]byte(rawReq)); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(conn)
		statusLine, err := br.ReadString('\n')
		if err != nil || !strings.HasPrefix(statusLine, "HTTP/1.1 200") {
			t.Fatalf("h1 CONNECT status line = (%q, %v)", statusLine, err)
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if line == "\r\n" {
				break
			}
		}
		if _, err := conn.Write([]byte("late")); err != nil {
			t.Fatal(err)
		}
		if err := conn.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(br)
		if err != nil || string(got) != "early-late" {
			t.Fatalf("h1 CONNECT echo = (%q, %v)", got, err)
		}
	})

	t.Run("h1_upgrade_connect_udp_capsules", func(t *testing.T) {
		dialH1 := func() (*tls.Conn, *bufio.Reader) {
			t.Helper()
			c, err := tls.Dial("tcp", addr, &tls.Config{
				ServerName:         "masque.test",
				InsecureSkipVerify: true,
				NextProtos:         []string{"http/1.1"},
			})
			if err != nil {
				t.Fatal(err)
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			return c, bufio.NewReader(c)
		}
		readResp := func(br *bufio.Reader) (string, http.Header) {
			t.Helper()
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			h := make(http.Header)
			for {
				hl, err := br.ReadString('\n')
				if err != nil {
					t.Fatal(err)
				}
				if hl == "\r\n" {
					break
				}
				if k, v, ok := strings.Cut(strings.TrimSpace(hl), ":"); ok {
					h.Add(k, strings.TrimSpace(v))
				}
			}
			return strings.TrimSpace(line), h
		}

		// Unauthenticated Upgrade: connect-udp returns 407 without AllowTarget.
		before := allowCalls.Load()
		c1, br1 := dialH1()
		req1 := fmt.Sprintf(
			"GET /.well-known/masque/udp/127.0.0.1/%d/ HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n",
			udpTarget.Port, addr,
		)
		_, _ = c1.Write([]byte(req1))
		st1, h1 := readResp(br1)
		_ = c1.Close()
		if !strings.HasPrefix(st1, "HTTP/1.1 407") {
			t.Fatalf("unauth h1 upgrade status = %q, want 407", st1)
		}
		if h1.Get("Proxy-Authenticate") != `Basic realm="masque"` {
			t.Fatalf("unauth h1 upgrade Proxy-Authenticate = %q", h1.Get("Proxy-Authenticate"))
		}
		if allowCalls.Load() != before {
			t.Fatal("AllowTarget called on unauthenticated h1 upgrade request")
		}

		// Malformed paths return 400.
		for _, badPath := range []string{
			"/.well-known/masque/udp/127.0.0.1/0/",
			"/.well-known/masque/udp/a/b/53/",
		} {
			cb, brb := dialH1()
			reqb := fmt.Sprintf(
				"GET %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n",
				badPath, addr, authHeader,
			)
			_, _ = cb.Write([]byte(reqb))
			stb, _ := readResp(brb)
			_ = cb.Close()
			if !strings.HasPrefix(stb, "HTTP/1.1 400") {
				t.Fatalf("bad path %q status = %q, want 400", badPath, stb)
			}
		}

		// Authenticated Upgrade exchanges small + 4096B UDP packets via Capsules.
		c2, br2 := dialH1()
		defer c2.Close()
		req2 := fmt.Sprintf(
			"GET /.well-known/masque/udp/127.0.0.1/%d/ HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n",
			udpTarget.Port, addr, authHeader,
		)
		if _, err := c2.Write([]byte(req2)); err != nil {
			t.Fatal(err)
		}
		st2, h2 := readResp(br2)
		if !strings.HasPrefix(st2, "HTTP/1.1 101") {
			t.Fatalf("auth h1 upgrade status = %q, want 101", st2)
		}
		if !strings.EqualFold(h2.Get("Upgrade"), "connect-udp") || h2.Get("Capsule-Protocol") != "?1" {
			t.Fatalf("unexpected 101 headers: %v", h2)
		}

		for _, payload := range [][]byte{
			[]byte("h1-cap-1"),
			[]byte("h1-cap-2"),
			bytes.Repeat([]byte{0x5A}, 4096),
		} {
			if err := masque.WriteDatagramCapsule(c2, payload); err != nil {
				t.Fatalf("write capsule (%dB): %v", len(payload), err)
			}
			raw, got, err := masque.ReadDatagramCapsule(br2)
			if err != nil {
				t.Fatalf("read capsule (%dB): %v", len(payload), err)
			}
			match := bytes.Equal(got, payload)
			pool.PutBuffer(raw)
			if !match {
				t.Fatalf("capsule echo mismatch for %dB payload", len(payload))
			}
		}
	})

	t.Run("h2_extended_connect_udp_capsules", func(t *testing.T) {
		reqR, reqW := io.Pipe()
		rspR, rspW := io.Pipe()
		rw := newStreamingResponseWriter(rspW)

		req := &http.Request{
			Method:     http.MethodConnect,
			Proto:      "HTTP/2.0",
			ProtoMajor: 2,
			ProtoMinor: 0,
			Host:       addr,
			URL: &url.URL{
				Scheme: "https",
				Host:   addr,
				Path:   "/.well-known/masque/udp/127.0.0.1/" + strconv.Itoa(udpTarget.Port) + "/",
			},
			Header: http.Header{
				":protocol":           []string{"connect-udp"},
				"Capsule-Protocol":    []string{"?1"},
				"Proxy-Authorization": []string{authHeader},
			},
			Body: reqR,
		}

		handlerDone := make(chan struct{})
		go func() {
			defer close(handlerDone)
			defer rspW.Close()
			srv.ServeHTTP(rw, req)
		}()

		select {
		case <-rw.started:
		case <-time.After(3 * time.Second):
			_ = reqW.Close()
			t.Fatal("timed out waiting for h2 CONNECT-UDP response")
		}
		if rw.status() != http.StatusOK {
			_ = reqW.Close()
			t.Fatalf("h2 CONNECT-UDP status = %d, want 200", rw.status())
		}
		if rw.Header().Get("Capsule-Protocol") != "?1" {
			_ = reqW.Close()
			t.Fatalf("h2 CONNECT-UDP missing Capsule-Protocol: ?1")
		}

		for _, payload := range [][]byte{
			[]byte("h2-cap-1"),
			bytes.Repeat([]byte{0xA5}, 4096),
		} {
			if err := masque.WriteDatagramCapsule(reqW, payload); err != nil {
				t.Fatalf("h2 write capsule (%dB): %v", len(payload), err)
			}
			raw, got, err := masque.ReadDatagramCapsule(rspR)
			if err != nil {
				t.Fatalf("h2 read capsule (%dB): %v", len(payload), err)
			}
			match := bytes.Equal(got, payload)
			pool.PutBuffer(raw)
			if !match {
				t.Fatalf("h2 capsule echo mismatch for %dB payload", len(payload))
			}
		}

		_ = reqW.Close()
		_ = rspR.Close()
		select {
		case <-handlerDone:
		case <-time.After(3 * time.Second):
			t.Fatal("h2 CONNECT-UDP handler did not exit after client closed request body")
		}
	})
}
