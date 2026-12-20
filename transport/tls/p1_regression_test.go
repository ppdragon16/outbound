package tls

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
)

type silentTCPDialer struct{ conn net.Conn }

func (d *silentTCPDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return d.conn, nil
}
func (d *silentTCPDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, netproxy.UnsupportedTunnelTypeError
}
func (d *silentTCPDialer) Connect() error    { return nil }
func (d *silentTCPDialer) Disconnect() error { return nil }
func (d *silentTCPDialer) Alive() bool       { return true }

func TestTlsDialContextHonoursHandshakeContext(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c) // blackhole server never answers ClientHello
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	cfg := &TLSConfig{Host: ln.Addr().String(), Sni: "example.com", AllowInsecure: true}
	d, err := cfg.Dialer(&dialer.ExtraOption{TlsImplementation: "tls"}, &silentTCPDialer{conn: raw})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, err = d.DialContext(ctx, "tcp", ln.Addr().String())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("DialContext err = %v, want context.DeadlineExceeded", err)
	}
}

func TestFragmentConnLargeFragmentDoesNotPanic(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	fc := NewFragmentConn(c1, 1500, 2000, 0, 0) // > 1024 previously panicked!
	payload := bytes.Repeat([]byte{0x5A}, 2200)
	rec := make([]byte, 5+len(payload))
	rec[0] = 22 // Handshake
	rec[1] = 3
	rec[2] = 1
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(payload)))
	copy(rec[5:], payload)

	readDone := make(chan []byte, 1)
	go func() {
		var out []byte
		buf := make([]byte, 4096)
		for len(out) < len(payload) {
			n, err := c2.Read(buf)
			if err != nil {
				break
			}
			out = append(out, buf[:n]...)
		}
		readDone <- out
	}()

	n, err := fc.Write(rec)
	if err != nil || n != len(rec) {
		t.Fatalf("FragmentConn.Write = (%d, %v), want (%d, nil)", n, err, len(rec))
	}
	got := <-readDone
	if len(got) < len(payload)+5 {
		t.Fatalf("received %d bytes, want >= %d", len(got), len(payload)+5)
	}
}

func TestRealityStripsSpiderQueryParams(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pbk := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	rawURL := "reality://127.0.0.1:443?sni=example.com&fp=chrome&pbk=" + pbk + "&spx=%2Findex%3Fp%3D10-20%26foo%3D1"
	r, err := NewReality(rawURL, &silentTCPDialer{})
	if err != nil {
		t.Fatalf("NewReality: %v", err)
	}
	if strings.Contains(r.spiderX, "p=") {
		t.Fatalf("spiderX still contains stripped spider param: %q", r.spiderX)
	}
	if r.spiderX != "/index?foo=1" {
		t.Fatalf("spiderX = %q, want %q", r.spiderX, "/index?foo=1")
	}
	if r.spiderY[0] != 10 || r.spiderY[1] != 20 {
		t.Fatalf("spiderY[0:2] = %v, want [10 20]", r.spiderY[:2])
	}
}
