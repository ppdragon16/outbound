package masque

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/protocol/masque/server"
	utls "github.com/refraction-networking/utls"
)

func TestParseMasqueURLBasicAuth(t *testing.T) {
	cases := []struct {
		name     string
		link     string
		wantHost string
		wantUser string
		wantPass string
	}{
		{
			name:     "user_and_pass",
			link:     "masque://alice:secret@proxy.example.com:443?sni=s.example",
			wantHost: "proxy.example.com:443",
			wantUser: "alice",
			wantPass: "secret",
		},
		{
			name:     "percent_encoded_special_chars",
			link:     "masque://alice:p%3As%40w@proxy.example.com:443",
			wantHost: "proxy.example.com:443",
			wantUser: "alice",
			wantPass: "p:s@w",
		},
		{
			name:     "ipv6_host",
			link:     "masque://u:p@[::1]:443",
			wantHost: "[::1]:443",
			wantUser: "u",
			wantPass: "p",
		},
		{
			name:     "username_only",
			link:     "masque://user@host:443",
			wantHost: "host:443",
			wantUser: "user",
			wantPass: "",
		},
		{
			name:     "password_only",
			link:     "masque://:pass@host:443",
			wantHost: "host:443",
			wantUser: "",
			wantPass: "pass",
		},
		{
			name:     "no_userinfo",
			link:     "masque://host:443",
			wantHost: "host:443",
			wantUser: "",
			wantPass: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, _, err := NewMasque(tc.link)
			if err != nil {
				t.Fatalf("NewMasque(%q): %v", tc.link, err)
			}
			m := d.(*Masque)
			if m.Host != tc.wantHost || m.Username != tc.wantUser || m.Password != tc.wantPass {
				t.Fatalf("got (host=%q, user=%q, pass=%q), want (%q, %q, %q)",
					m.Host, m.Username, m.Password, tc.wantHost, tc.wantUser, tc.wantPass)
			}
		})
	}

	t.Run("reject_colon_in_username", func(t *testing.T) {
		if _, _, err := NewMasque("masque://a%3Ab:pass@proxy.example.com:443"); err == nil {
			t.Fatal("expected error for colon in basic auth username")
		}
	})

	t.Run("redact_credentials_on_url_parse_error", func(t *testing.T) {
		_, _, err := NewMasque("masque://alice:supersecret%zz@proxy.example.com:443")
		if err == nil {
			t.Fatal("expected error for malformed percent-escape in password")
		}
		if strings.Contains(err.Error(), "supersecret") || strings.Contains(err.Error(), "alice") {
			t.Fatalf("parse error leaked credentials: %v", err)
		}
	})
}

func TestDialerBasicAuthEndToEnd(t *testing.T) {
	c := selfSignedCert(t)
	srv, err := server.New(server.Config{
		Certificate: utls.Certificate{Certificate: c.Certificate, PrivateKey: c.PrivateKey},
		Users:       map[string]string{"alice": "s:ecret"},
		AllowTarget: func(string, netip.AddrPort) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	pcSrv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(pcSrv) }()
	t.Cleanup(func() { _ = srv.Close() })
	proxyAddr := pcSrv.LocalAddr().String()

	// TCP echo target.
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tcpLn.Close() })
	go func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()

	// UDP echo target.
	udpEcho, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udpEcho.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpEcho.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(buf[:n], addr)
		}
	}()

	// Valid credentials via URL (percent-encoded colon in password).
	cfg, _, err := NewMasque("masque://alice:s%3Aecret@" + proxyAddr + "?insecure=1&strict=1")
	if err != nil {
		t.Fatal(err)
	}
	d, err := cfg.Dialer(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Disconnect() })

	conn, err := d.DialContext(context.Background(), "tcp", tcpLn.Addr().String())
	if err != nil {
		t.Fatalf("tcp dial failed: %v", err)
	}
	const tcpMsg = "dialer-auth-tcp"
	if _, err := conn.Write([]byte(tcpMsg)); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	got := make([]byte, len(tcpMsg))
	if _, err := io.ReadFull(conn, got); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	_ = conn.Close()
	if string(got) != tcpMsg {
		t.Fatalf("tcp echo = %q, want %q", got, tcpMsg)
	}

	upc, err := d.ListenPacket(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer upc.Close()
	if err := upc.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	const udpMsg = "dialer-auth-udp"
	if _, err := upc.WriteTo([]byte(udpMsg), udpEcho.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 128)
	n, _, err := upc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != udpMsg {
		t.Fatalf("udp echo = %q, want %q", buf[:n], udpMsg)
	}

	// Wrong password and missing credentials must fail with 407.
	for _, tc := range []struct {
		name string
		link string
	}{
		{"wrong_password", "masque://alice:wrong@" + proxyAddr + "?insecure=1&strict=1"},
		{"missing_credentials", "masque://" + proxyAddr + "?insecure=1&strict=1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			badCfg, _, err := NewMasque(tc.link)
			if err != nil {
				t.Fatal(err)
			}
			badD, err := badCfg.Dialer(nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer badD.Disconnect()
			if _, err := badD.DialContext(context.Background(), "tcp", tcpLn.Addr().String()); err == nil || !strings.Contains(err.Error(), "407") {
				t.Fatalf("err = %v, want 407", err)
			}
		})
	}
}
