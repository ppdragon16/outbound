package server_test

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	masque "github.com/daeuniverse/outbound/protocol/masque"
	"github.com/daeuniverse/outbound/protocol/masque/server"
)

func startAuthProxy(t *testing.T, conf server.Config) string {
	t.Helper()
	if len(conf.Certificate.Certificate) == 0 {
		conf.Certificate = cert(t)
	}
	srv, err := server.New(conf)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(pc) }()
	t.Cleanup(func() { _ = srv.Close() })
	return pc.LocalAddr().String()
}

func TestBasicAuthTCPAndUDP(t *testing.T) {
	users := map[string]string{
		"alice":      "s:ecret",
		"empty-pass": "",
		"":           "empty-user",
		"bob":        "hunter2",
	}
	proxy := startAuthProxy(t, server.Config{
		Users:       users,
		AllowTarget: func(string, netip.AddrPort) error { return nil },
	})
	// Mutating the caller's map after server.New must not affect auth.
	users["alice"] = "mutated"
	users["eve"] = "intruder"

	tcpTarget := startTCPEcho(t)
	udpTarget := startUDPEcho(t)

	for _, cred := range []struct {
		name string
		user string
		pass string
	}{
		{"password_with_colon", "alice", "s:ecret"},
		{"empty_password", "empty-pass", ""},
		{"empty_username", "", "empty-user"},
		{"second_user", "bob", "hunter2"},
	} {
		t.Run(cred.name, func(t *testing.T) {
			for _, strict := range []bool{false, true} {
				opts := []masque.Option{masque.WithBasicAuth(cred.user, cred.pass)}
				if strict {
					opts = append(opts, masque.WithStrictConnect())
				}
				c := newClient(t, proxy, opts...)
				conn, err := c.DialContext(context.Background(), "tcp", tcpTarget)
				if err != nil {
					t.Fatalf("tcp dial (strict=%v): %v", strict, err)
				}
				msg := []byte("hello-tcp-" + cred.name)
				if _, err := conn.Write(msg); err != nil {
					_ = conn.Close()
					t.Fatalf("tcp write: %v", err)
				}
				got := make([]byte, len(msg))
				if _, err := io.ReadFull(conn, got); err != nil {
					_ = conn.Close()
					t.Fatalf("tcp read: %v", err)
				}
				_ = conn.Close()
				if string(got) != string(msg) {
					t.Fatalf("tcp echo = %q, want %q", got, msg)
				}
			}

			c := newClient(t, proxy, masque.WithBasicAuth(cred.user, cred.pass))
			pc, err := c.ListenPacket(context.Background())
			if err != nil {
				t.Fatalf("udp ListenPacket: %v", err)
			}
			defer pc.Close()
			if err := pc.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			msg := []byte("hello-udp-" + cred.name)
			if _, err := pc.WriteTo(msg, udpTarget); err != nil {
				t.Fatalf("udp write: %v", err)
			}
			buf := make([]byte, 128)
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				t.Fatalf("udp read: %v", err)
			}
			if string(buf[:n]) != string(msg) {
				t.Fatalf("udp echo = %q, want %q", buf[:n], msg)
			}
		})
	}
}

func TestBasicAuthRejectedReturns407WithoutCallingAllowTarget(t *testing.T) {
	var allowCalls atomic.Int32
	conf := server.Config{
		Certificate: cert(t),
		Users:       map[string]string{"alice": "secret"},
		AllowTarget: func(string, netip.AddrPort) error {
			allowCalls.Add(1)
			return nil
		},
	}
	srv, err := server.New(conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Direct ServeHTTP checks for raw malformed / duplicate / oversized headers.
	rawCases := []struct {
		name    string
		headers []string
	}{
		{"missing", nil},
		{"wrong_password", []string{"Basic " + base64.StdEncoding.EncodeToString([]byte("alice:wrong"))}},
		{"wrong_username", []string{"Basic " + base64.StdEncoding.EncodeToString([]byte("bob:secret"))}},
		{"non_basic_scheme", []string{"Bearer " + base64.StdEncoding.EncodeToString([]byte("alice:secret"))}},
		{"malformed_base64", []string{"Basic !!!not-base64!!!"}},
		{"missing_colon", []string{"Basic " + base64.StdEncoding.EncodeToString([]byte("alicesecret"))}},
		{"empty_token", []string{"Basic   "}},
		{"oversized_header", []string{"Basic " + strings.Repeat("A", 9000)}},
		{"duplicate_headers", []string{
			"Basic " + base64.StdEncoding.EncodeToString([]byte("alice:secret")),
			"Basic " + base64.StdEncoding.EncodeToString([]byte("alice:secret")),
		}},
	}
	for _, tc := range rawCases {
		for _, proto := range []string{"HTTP/3.0", "connect-udp"} {
			t.Run("raw_"+proto+"_"+tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodConnect, "https://proxy.test/.well-known/masque/udp/127.0.0.1/53/", nil)
				req.Host = "127.0.0.1:53"
				req.Proto = proto
				for _, h := range tc.headers {
					req.Header.Add("Proxy-Authorization", h)
				}
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, req)
				if rec.Code != http.StatusProxyAuthRequired {
					t.Fatalf("status = %d, want 407", rec.Code)
				}
				if got := rec.Header().Get("Proxy-Authenticate"); got != `Basic realm="masque"` {
					t.Fatalf("Proxy-Authenticate = %q, want %q", got, `Basic realm="masque"`)
				}
			})
		}
	}

	// 2. Wire-level HTTP/3 checks with real masque.Client (TCP + UDP).
	proxy := startAuthProxy(t, server.Config{
		Users: map[string]string{"alice": "secret"},
		AllowTarget: func(string, netip.AddrPort) error {
			allowCalls.Add(1)
			return nil
		},
	})
	udpTarget := startUDPEcho(t)
	wireCases := []struct {
		name string
		opts []masque.Option
	}{
		{"missing", nil},
		{"wrong_password", []masque.Option{masque.WithBasicAuth("alice", "wrong")}},
		{"wrong_username", []masque.Option{masque.WithBasicAuth("eve", "secret")}},
	}
	for _, tc := range wireCases {
		t.Run("wire_"+tc.name, func(t *testing.T) {
			strictOpts := append(append([]masque.Option(nil), tc.opts...), masque.WithStrictConnect())
			c := newClient(t, proxy, strictOpts...)
			if _, err := c.DialContext(context.Background(), "tcp", "127.0.0.1:19099"); err == nil || !strings.Contains(err.Error(), "407") {
				t.Fatalf("tcp strict err = %v, want 407", err)
			}

			pc, err := c.ListenPacket(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			if _, err := pc.WriteTo([]byte("blocked"), udpTarget); err == nil || !strings.Contains(err.Error(), "407") {
				t.Fatalf("udp err = %v, want 407", err)
			}
		})
	}

	if calls := allowCalls.Load(); calls != 0 {
		t.Fatalf("AllowTarget was called %d times on unauthenticated requests, want 0", calls)
	}
}

func TestNonConnectDoesNotLeakProxyAuthenticate(t *testing.T) {
	srv, err := server.New(server.Config{
		Certificate: cert(t),
		Users:       map[string]string{"alice": "secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	req := httptest.NewRequest(http.MethodGet, "https://proxy.test/", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
	if got := rec.Header().Get("Proxy-Authenticate"); got != "" {
		t.Fatalf("GET response leaked Proxy-Authenticate: %q", got)
	}
}

func TestCustomAuthCallback(t *testing.T) {
	// Standalone callback.
	proxy := startAuthProxy(t, server.Config{
		Auth: func(user, pass string) bool {
			return user == "cb" && pass == "ok"
		},
		AllowTarget: func(string, netip.AddrPort) error { return nil },
	})
	target := startTCPEcho(t)

	okClient := newClient(t, proxy, masque.WithStrictConnect(), masque.WithBasicAuth("cb", "ok"))
	conn, err := okClient.DialContext(context.Background(), "tcp", target)
	if err != nil {
		t.Fatalf("standalone callback valid auth failed: %v", err)
	}
	_ = conn.Close()

	badClient := newClient(t, proxy, masque.WithStrictConnect(), masque.WithBasicAuth("cb", "nope"))
	if _, err := badClient.DialContext(context.Background(), "tcp", target); err == nil || !strings.Contains(err.Error(), "407") {
		t.Fatalf("standalone callback invalid auth err = %v, want 407", err)
	}

	// Combined Users + Auth: either matching authorizes the request.
	proxyBoth := startAuthProxy(t, server.Config{
		Users: map[string]string{"static": "pw"},
		Auth: func(user, pass string) bool {
			return user == "dynamic" && pass == "tok"
		},
		AllowTarget: func(string, netip.AddrPort) error { return nil },
	})
	for _, cred := range [][2]string{{"static", "pw"}, {"dynamic", "tok"}} {
		c := newClient(t, proxyBoth, masque.WithStrictConnect(), masque.WithBasicAuth(cred[0], cred[1]))
		conn, err := c.DialContext(context.Background(), "tcp", target)
		if err != nil {
			t.Fatalf("combined auth failed for %q: %v", cred[0], err)
		}
		_ = conn.Close()
	}
	deny := newClient(t, proxyBoth, masque.WithStrictConnect(), masque.WithBasicAuth("other", "bad"))
	if _, err := deny.DialContext(context.Background(), "tcp", target); err == nil || !strings.Contains(err.Error(), "407") {
		t.Fatalf("combined auth deny err = %v, want 407", err)
	}
}
