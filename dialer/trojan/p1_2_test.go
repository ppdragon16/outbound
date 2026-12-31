package trojan

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/direct"
	_ "github.com/daeuniverse/outbound/protocol/trojanc"
	_ "github.com/daeuniverse/outbound/transport/shadowtls"
)

func readTrTLSFrame(r io.Reader) ([]byte, error) {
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

func startTrSTLSv3Server(t *testing.T, host, password string, handle func(net.Conn)) string {
	t.Helper()
	camoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { camoLn.Close() })
	camoSrv := tls.NewListener(camoLn, &tls.Config{
		Certificates: []tls.Certificate{makeTrSelfSignedCert(t, host)},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	})
	go func() {
		for {
			c, err := camoSrv.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				ch, err := readTrTLSFrame(client)
				if err != nil {
					return
				}
				camo, err := net.Dial("tcp", camoLn.Addr().String())
				if err != nil {
					return
				}
				if _, err := camo.Write(ch); err != nil {
					_ = camo.Close()
					return
				}
				sh, err := readTrTLSFrame(camo)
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
						f, err := readTrTLSFrame(camo)
						if err != nil {
							return
						}
						if f[0] != 23 {
							if _, err := client.Write(f); err != nil {
								return
							}
							continue
						}
						p := f[5:]
						for i := range p {
							p[i] ^= key[i%len(key)]
						}
						hs.Write(p)
						tag := hs.Sum(nil)[:4]
						binary.BigEndian.PutUint16(f[3:5], uint16(len(p)+4))
						bufs := net.Buffers{f[:5], tag, p}
						if _, err := bufs.WriteTo(client); err != nil {
							return
						}
					}
				}()
				hC := hmac.New(sha1.New, []byte(password))
				var first []byte
				for {
					f, err := readTrTLSFrame(client)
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
				if len(first) > 0 {
					if _, err := a.Write(first); err != nil {
						return
					}
				}
				go func() {
					for {
						f, err := readTrTLSFrame(client)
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
			}(client)
		}
	}()
	return ln.Addr().String()
}

func serveTrojanEcho(conn net.Conn, password string) {
	sum := sha256.Sum224([]byte(password))
	wantHash := hex.EncodeToString(sum[:])
	hdr := make([]byte, 56+2+1+1)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return
	}
	if string(hdr[:56]) != wantHash || hdr[56] != '\r' || hdr[57] != '\n' || hdr[58] != 1 {
		return
	}
	// IPv4 addr (4) + port (2) + CRLF (2)
	var rest [8]byte
	if hdr[59] == 1 {
		if _, err := io.ReadFull(conn, rest[:]); err != nil {
			return
		}
	}
	_, _ = io.Copy(conn, conn)
}

func TestTrojanShadowTLSParseAndE2E(t *testing.T) {
	const (
		host   = "example.com"
		stlsPW = "tr-stls-pw"
		trPW   = "tr-user-pw"
	)

	// Parse/Export round-trip.
	orig := "trojan://" + trPW + "@example.com:443?sni=inner.example&security=none&stls=3&stlspass=" + stlsPW + "&stlsni=" + host + "&stlsstrict=1#tr-stls"
	parsed, err := ParseTrojanURL(orig)
	if err != nil {
		t.Fatalf("ParseTrojanURL: %v", err)
	}
	reparsed, err := ParseTrojanURL(parsed.ExportToURL())
	if err != nil {
		t.Fatalf("re-parse: %v", err)
	}
	if reparsed.Security != "none" || reparsed.Stls != "3" || reparsed.StlsPass != stlsPW || reparsed.StlsSni != host || !reparsed.StlsStrict {
		t.Fatalf("round-trip mismatch: %+v", reparsed)
	}

	// 1. Inline Trojan + ShadowTLS (security=none, single outer TLS).
	srvNone := startTrSTLSv3Server(t, host, stlsPW, func(c net.Conn) {
		serveTrojanEcho(c, trPW)
	})
	t.Run("inline_security_none", func(t *testing.T) {
		link := "trojan://" + trPW + "@" + srvNone + "?security=none&stls=3&stlspass=" + stlsPW + "&stlsni=" + host + "&allowInsecure=1"
		ds, _, err := dialer.NewFromLink(link)
		if err != nil {
			t.Fatal(err)
		}
		d, err := ds[0].Dialer(&dialer.ExtraOption{}, direct.Direct)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := d.DialContext(ctx, "tcp", "1.2.3.4:80")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		msg := []byte("hello-trojan-inline-stls")
		if _, err := conn.Write(msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("got %q want %q", got, msg)
		}
	})

	// 2. Chained shadowtls:// -> trojan://?security=none.
	t.Run("chain_security_none", func(t *testing.T) {
		link := "shadowtls://" + stlsPW + "@" + srvNone + "?version=3&sni=" + host + "&allowInsecure=1 -> trojan://" + trPW + "@" + srvNone + "?security=none"
		ds, _, err := dialer.NewFromLink(link)
		if err != nil {
			t.Fatal(err)
		}
		var cur netproxy.Dialer = direct.Direct
		for _, hop := range ds {
			cur, err = hop.Dialer(&dialer.ExtraOption{}, cur)
			if err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := cur.DialContext(ctx, "tcp", "1.2.3.4:80")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		msg := []byte("hello-trojan-chain-none")
		if _, err := conn.Write(msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("got %q want %q", got, msg)
		}
	})

	// 3. Chained shadowtls:// -> trojan:// (inner TLS inside ShadowTLS).
	innerCert := makeTrSelfSignedCert(t, host)
	srvTLS := startTrSTLSv3Server(t, host, stlsPW, func(c net.Conn) {
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{innerCert}})
		defer tc.Close()
		if err := tc.Handshake(); err != nil {
			return
		}
		serveTrojanEcho(tc, trPW)
	})
	t.Run("chain_tls_in_shadowtls", func(t *testing.T) {
		link := "shadowtls://" + stlsPW + "@" + srvTLS + "?version=3&sni=" + host + "&allowInsecure=1 -> trojan://" + trPW + "@" + srvTLS + "?sni=" + host + "&allowInsecure=1"
		ds, _, err := dialer.NewFromLink(link)
		if err != nil {
			t.Fatal(err)
		}
		var cur netproxy.Dialer = direct.Direct
		for _, hop := range ds {
			cur, err = hop.Dialer(&dialer.ExtraOption{}, cur)
			if err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := cur.DialContext(ctx, "tcp", "1.2.3.4:80")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		msg := []byte("hello-trojan-tls-in-stls")
		if _, err := conn.Write(msg); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("got %q want %q", got, msg)
		}
	})
}
