package smux

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

// benchTLSConfigs returns a throwaway self-signed server config and a client
// config that accepts it.
func benchTLSConfigs(tb testing.TB) (server, client *tls.Config) {
	tb.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "smux-bench"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		tb.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}},
		&tls.Config{InsecureSkipVerify: true}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// startSmuxServer starts a TCP (optionally TLS) smux server. Every accepted
// stream is served by writing data forever (download) or by discarding
// received data (upload).
func startSmuxServer(tb testing.TB, serverTLS *tls.Config, cfg *Config, download bool, chunk int) (net.Addr, func()) {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				if serverTLS != nil {
					c = tls.Server(c, serverTLS)
				}
				sess, err := Server(c, cfg)
				if err != nil {
					c.Close()
					return
				}
				for {
					stream, err := sess.AcceptStream()
					if err != nil {
						_ = sess.Close()
						return
					}
					go func(st *Stream) {
						defer st.Close()
						if download {
							buf := make([]byte, chunk)
							for {
								if _, err := st.Write(buf); err != nil {
									return
								}
							}
						}
						_, _ = io.Copy(io.Discard, st)
					}(stream)
				}
			}(c)
		}
	}()
	return ln.Addr(), func() { _ = ln.Close() }
}

func benchSmuxTransfer(b *testing.B, useTLS bool, download bool, writeSize int) {
	b.Helper()
	serverTLS, clientTLS := (*tls.Config)(nil), (*tls.Config)(nil)
	if useTLS {
		serverTLS, clientTLS = benchTLSConfigs(b)
	}
	cfg := *DefaultConfig
	cfg.Version = 1
	cfg.KeepAliveInterval = time.Hour
	cfg.KeepAliveTimeout = 0
	addr, stop := startSmuxServer(b, serverTLS, &cfg, download, writeSize)
	defer stop()

	raw, err := net.Dial("tcp", addr.String())
	if err != nil {
		b.Fatal(err)
	}
	var conn io.ReadWriteCloser = raw
	if clientTLS != nil {
		conn = tls.Client(raw, clientTLS)
	}
	sess, err := Client(conn, &cfg)
	if err != nil {
		b.Fatal(err)
	}
	defer sess.Close()
	stream, err := sess.OpenStream()
	if err != nil {
		b.Fatal(err)
	}
	defer stream.Close()

	const block = 1 << 20
	transfer := func() error {
		if download {
			_, err := io.CopyN(io.Discard, stream, block)
			return err
		}
		_, err := io.CopyN(stream, zeroReader{}, block)
		return err
	}
	// Warm up the receive window and session autotuning.
	for i := 0; i < 8; i++ {
		if err := transfer(); err != nil {
			b.Fatal(err)
		}
	}
	b.SetBytes(block)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := transfer(); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkSmuxE2E measures a real smux session (Client/Server, one stream,
// 1MiB blocks) over plain TCP and TLS, in both directions, with the server
// emitting 4KiB or 32KiB frames.
func BenchmarkSmuxE2E(b *testing.B) {
	for _, useTLS := range []bool{false, true} {
		for _, download := range []bool{true, false} {
			for _, writeSize := range []int{64, 128, 4096, 32768} {
				transport := "plain"
				if useTLS {
					transport = "tls"
				}
				direction := "down"
				if !download {
					direction = "up"
				}
				name := fmt.Sprintf("%s/%s/%dB", transport, direction, writeSize)
				b.Run(name, func(b *testing.B) {
					benchSmuxTransfer(b, useTLS, download, writeSize)
				})
			}
		}
	}
}
