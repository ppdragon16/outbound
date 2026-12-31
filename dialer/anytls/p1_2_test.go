package anytls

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
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	_ "github.com/daeuniverse/outbound/protocol/anytls"
	"github.com/daeuniverse/outbound/protocol/direct"
	_ "github.com/daeuniverse/outbound/transport/shadowtls"
)

func makeAnyCert(t *testing.T, host string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func readAnyTLSFrame(r io.Reader) ([]byte, error) {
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

func startAnySTLSv3Server(t *testing.T, host, password string, handle func(net.Conn)) string {
	t.Helper()
	camoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { camoLn.Close() })
	camoSrv := tls.NewListener(camoLn, &tls.Config{
		Certificates: []tls.Certificate{makeAnyCert(t, host)},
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
				ch, err := readAnyTLSFrame(client)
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
				sh, err := readAnyTLSFrame(camo)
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
						f, err := readAnyTLSFrame(camo)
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
					f, err := readAnyTLSFrame(client)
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
						f, err := readAnyTLSFrame(client)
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

func serveAnyTLSEcho(conn net.Conn, password string) {
	wantKey := sha256.Sum256([]byte(password))
	var auth [34]byte
	if _, err := io.ReadFull(conn, auth[:]); err != nil {
		return
	}
	if !bytes.Equal(auth[:32], wantKey[:]) {
		return
	}
	padLen := int(binary.BigEndian.Uint16(auth[32:34]))
	if padLen > 0 {
		if _, err := io.CopyN(io.Discard, conn, int64(padLen)); err != nil {
			return
		}
	}
	writeFrame := func(cmd byte, sid uint32, data []byte) error {
		var hdr [7]byte
		hdr[0] = cmd
		binary.BigEndian.PutUint32(hdr[1:5], sid)
		binary.BigEndian.PutUint16(hdr[5:7], uint16(len(data)))
		bufs := net.Buffers{hdr[:], data}
		_, err := bufs.WriteTo(conn)
		return err
	}
	synSeen := make(map[uint32]bool)
	var hdr [7]byte
	for {
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		cmd := hdr[0]
		sid := binary.BigEndian.Uint32(hdr[1:5])
		n := int(binary.BigEndian.Uint16(hdr[5:7]))
		data := make([]byte, n)
		if n > 0 {
			if _, err := io.ReadFull(conn, data); err != nil {
				return
			}
		}
		switch cmd {
		case 1: // cmdSYN
			_ = writeFrame(7, sid, nil) // cmdSYNACK
		case 2: // cmdPSH
			if !synSeen[sid] {
				synSeen[sid] = true
				// Strip SOCKS5 target addr: IPv4 = 1+4+2 = 7 bytes.
				if len(data) >= 7 && data[0] == 1 {
					data = data[7:]
				}
			}
			if len(data) > 0 {
				if err := writeFrame(2, sid, data); err != nil {
					return
				}
			}
		case 3: // cmdFIN
			_ = writeFrame(3, sid, nil)
			return
		case 4: // cmdSettings
			_ = writeFrame(10, 0, []byte("v=2"))
		case 8: // cmdHeartRequest
			_ = writeFrame(9, sid, data)
		}
	}
}

func TestAnyTLSShadowTLSParseAndE2E(t *testing.T) {
	const (
		host   = "example.com"
		stlsPW = "any-stls-pw"
		anyPW  = "any-user-pw"
	)

	parsed, err := parseAnytlsURL("anytls://" + anyPW + "@example.com:443?security=none&stls=3&stlspass=" + stlsPW + "&stlsni=" + host + "&stlsstrict=1#a")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Security != "none" || parsed.Stls != "3" || parsed.StlsPass != stlsPW || parsed.StlsSni != host || !parsed.StlsStrict {
		t.Fatalf("unexpected parsed config: %+v", parsed)
	}

	srvNone := startAnySTLSv3Server(t, host, stlsPW, func(c net.Conn) {
		serveAnyTLSEcho(c, anyPW)
	})

	t.Run("inline_security_none", func(t *testing.T) {
		link := "anytls://" + anyPW + "@" + srvNone + "?security=none&stls=3&stlspass=" + stlsPW + "&stlsni=" + host + "&allowInsecure=1&minIdleSession=0"
		ds, _, err := dialer.NewFromLink(link)
		if err != nil {
			t.Fatal(err)
		}
		d, err := ds[0].Dialer(&dialer.ExtraOption{}, direct.Direct)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Disconnect()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := d.DialContext(ctx, "tcp", "1.2.3.4:80")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		msg := []byte("hello-anytls-inline-stls")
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

	t.Run("chain_security_none", func(t *testing.T) {
		link := "shadowtls://" + stlsPW + "@" + srvNone + "?version=3&sni=" + host + "&allowInsecure=1 -> anytls://" + anyPW + "@" + srvNone + "?security=none&minIdleSession=0"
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
		defer cur.Disconnect()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := cur.DialContext(ctx, "tcp", "1.2.3.4:80")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		msg := []byte("hello-anytls-chain-none")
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

	innerCert := makeAnyCert(t, host)
	srvTLS := startAnySTLSv3Server(t, host, stlsPW, func(c net.Conn) {
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{innerCert}})
		defer tc.Close()
		if err := tc.Handshake(); err != nil {
			return
		}
		serveAnyTLSEcho(tc, anyPW)
	})

	t.Run("chain_tls_in_shadowtls", func(t *testing.T) {
		link := "shadowtls://" + stlsPW + "@" + srvTLS + "?version=3&sni=" + host + "&allowInsecure=1 -> anytls://" + anyPW + "@" + srvTLS + "?sni=" + host + "&allowInsecure=1&minIdleSession=0"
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
		defer cur.Disconnect()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := cur.DialContext(ctx, "tcp", "1.2.3.4:80")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		msg := []byte("hello-anytls-tls-in-stls")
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
