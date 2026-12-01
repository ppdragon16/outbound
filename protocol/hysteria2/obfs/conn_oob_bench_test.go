// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package obfs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go"
	utls "github.com/refraction-networking/utls"
)

// perPacketOnly exposes the socket-configuration methods but not
// ReadMsgUDP/WriteMsgUDP, so the wrapper stays on the per-packet tier: the
// "before" side of the comparison.
type perPacketOnly struct {
	pc *net.UDPConn
}

func (c *perPacketOnly) ReadFrom(p []byte) (int, net.Addr, error) { return c.pc.ReadFrom(p) }
func (c *perPacketOnly) WriteTo(p []byte, a net.Addr) (int, error) {
	return c.pc.WriteTo(p, a)
}
func (c *perPacketOnly) Close() error                       { return c.pc.Close() }
func (c *perPacketOnly) LocalAddr() net.Addr                { return c.pc.LocalAddr() }
func (c *perPacketOnly) RemoteAddr() net.Addr               { return c.pc.RemoteAddr() }
func (c *perPacketOnly) SetDeadline(t time.Time) error      { return c.pc.SetDeadline(t) }
func (c *perPacketOnly) SetReadDeadline(t time.Time) error  { return c.pc.SetReadDeadline(t) }
func (c *perPacketOnly) SetWriteDeadline(t time.Time) error { return c.pc.SetWriteDeadline(t) }
func (c *perPacketOnly) SetReadBuffer(n int) error          { return c.pc.SetReadBuffer(n) }
func (c *perPacketOnly) SetWriteBuffer(n int) error         { return c.pc.SetWriteBuffer(n) }
func (c *perPacketOnly) SyscallConn() (syscall.RawConn, error) {
	return c.pc.SyscallConn()
}

func benchTLS(b *testing.B) *utls.Config {
	b.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	tmpl := x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		b.Fatal(err)
	}
	return &utls.Config{
		Certificates:       []utls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:         []string{"obfs-bench"},
		InsecureSkipVerify: true,
	}
}

// benchRelay measures a full-duplex echo of payloadSize over one obfuscated
// QUIC connection. inner selects the tier: a bare *net.UDPConn takes the OOB
// tier, perPacketOnly stays on the per-packet path.
func benchRelay(b *testing.B, inner func(*net.UDPConn) net.PacketConn, payloadSize int) {
	b.Helper()
	tlsConf := benchTLS(b)
	psk := []byte("cry_me_a_river")

	serverUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { serverUDP.Close() })
	serverConn, err := WrapPacketConnSalamander(inner(serverUDP), psk)
	if err != nil {
		b.Fatal(err)
	}
	ln, err := quic.Listen(serverConn, tlsConf, &quic.Config{})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { ln.Close() })

	go func() {
		conn, aerr := ln.Accept(context.Background())
		if aerr != nil {
			return
		}
		for {
			str, serr := conn.AcceptStream(context.Background())
			if serr != nil {
				return
			}
			go func() {
				_, _ = io.Copy(str, str)
				str.Close()
			}()
		}
	}()

	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { clientUDP.Close() })
	clientConn, err := WrapPacketConnSalamander(inner(clientUDP), psk)
	if err != nil {
		b.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := quic.Dial(ctx, clientConn, serverUDP.LocalAddr(), tlsConf, &quic.Config{})
	if err != nil {
		b.Fatalf("dial: %v", err)
	}
	b.Cleanup(func() { conn.CloseWithError(0, "") })

	payload := make([]byte, payloadSize)
	if _, err := rand.Read(payload); err != nil {
		b.Fatal(err)
	}
	got := make([]byte, payloadSize)

	b.SetBytes(int64(2 * payloadSize)) // up + down
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		str, oerr := conn.OpenStreamSync(ctx)
		if oerr != nil {
			b.Fatal(oerr)
		}
		writeErr := make(chan error, 1)
		go func() {
			_, werr := str.Write(payload)
			if werr == nil {
				werr = str.Close()
			}
			writeErr <- werr
		}()
		if _, rerr := io.ReadFull(str, got); rerr != nil {
			b.Fatalf("read: %v", rerr)
		}
		if werr := <-writeErr; werr != nil {
			b.Fatalf("write: %v", werr)
		}
		str.Close()
	}
}

// The two benchmarks below compare the wrapper tiers on a full-duplex relay:
// BenchmarkObfsRelayPerPacket keeps the per-packet path (one socket call per
// datagram), BenchmarkObfsRelayOOB gives quic-go the OOB path (recvmmsg batches
// and UDP GSO). Run with
//
//	go test ./protocol/hysteria2/obfs/ -run XXX -bench ObfsRelay -benchtime 10x
//
// The interesting number is not just ns/op: the per-packet tier issues one
// socket call per datagram in each direction, while the OOB tier issues one per
// batch.
func BenchmarkObfsRelayPerPacket(b *testing.B) {
	benchRelay(b, func(c *net.UDPConn) net.PacketConn { return &perPacketOnly{pc: c} }, 1<<20)
}

func BenchmarkObfsRelayOOB(b *testing.B) {
	benchRelay(b, func(c *net.UDPConn) net.PacketConn { return c }, 1<<20)
}
