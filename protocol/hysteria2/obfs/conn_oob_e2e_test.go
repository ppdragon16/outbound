// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package obfs

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go"
	utls "github.com/refraction-networking/utls"
)

// TestOOBTierCarriesAQUICConnection is the end-to-end proof that the OOB tier
// is wire-compatible: a QUIC connection between two salamander-wrapped sockets
// moves a payload larger than one datagram, which exercises batched reads and
// (on Linux) UDP GSO on both directions. The wrappers take the OOB tier on both
// ends, so the QUIC layer only ever sees deobfuscated bytes.
func TestOOBTierCarriesAQUICConnection(t *testing.T) {
	psk := []byte("cry_me_a_river")

	tlsConf, err := selfSignedTLS()
	if err != nil {
		t.Fatal(err)
	}

	// Server: listen on a wrapped socket.
	serverUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer serverUDP.Close()
	serverConn, err := WrapPacketConnSalamander(serverUDP, psk)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := serverConn.(*obfsPacketConnOOB); !ok {
		t.Fatalf("server side did not take the OOB tier: %T", serverConn)
	}
	ln, err := quic.Listen(serverConn, tlsConf, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Client: dial through a wrapped socket.
	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer clientUDP.Close()
	clientConn, err := WrapPacketConnSalamander(clientUDP, psk)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := clientConn.(*obfsPacketConnOOB); !ok {
		t.Fatalf("client side did not take the OOB tier: %T", clientConn)
	}

	srvCh := make(chan error, 1)
	go func() {
		conn, aerr := ln.Accept(context.Background())
		if aerr != nil {
			srvCh <- aerr
			return
		}
		str, serr := conn.AcceptStream(context.Background())
		if serr != nil {
			srvCh <- serr
			return
		}
		_, cerr := io.Copy(str, str) // echo
		str.Close()
		srvCh <- cerr
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := quic.Dial(ctx, clientConn, serverUDP.LocalAddr(), tlsConf, nil)
	if err != nil {
		t.Fatalf("dial through obfs: %v", err)
	}
	defer conn.CloseWithError(0, "")

	payload := make([]byte, 256<<10)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	str, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = str.Write(payload)
		_ = str.Close()
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(str, got); err != nil {
		t.Fatalf("reading the echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echoed payload differs from what was sent over the obfuscated connection")
	}
	select {
	case err := <-srvCh:
		if err != nil {
			t.Fatalf("server side: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server side did not finish")
	}
}

// selfSignedTLS builds a throwaway certificate for the round-trip test.
func selfSignedTLS() (*utls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &utls.Config{
		Certificates:       []utls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:         []string{"obfs-e2e"},
		InsecureSkipVerify: true,
	}, nil
}

// TestOOBTierIsNotBypassed is the negative half: an obfuscated client must not
// complete a handshake against a plain server. If any layer let the raw bytes
// through, this would succeed and every positive test above would prove
// nothing about the wire.
func TestOOBTierIsNotBypassed(t *testing.T) {
	tlsConf, err := selfSignedTLS()
	if err != nil {
		t.Fatal(err)
	}
	serverUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer serverUDP.Close()
	// Plain listener: no obfuscation on the server side.
	ln, err := quic.Listen(serverUDP, tlsConf, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, aerr := ln.Accept(context.Background())
		if aerr == nil {
			_ = conn.CloseWithError(0, "")
		}
	}()

	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer clientUDP.Close()
	clientConn, err := WrapPacketConnSalamander(clientUDP, []byte("cry_me_a_river"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := quic.Dial(ctx, clientConn, serverUDP.LocalAddr(), tlsConf, nil)
	if err == nil {
		_ = conn.CloseWithError(0, "")
		t.Fatal("obfuscated client completed a handshake with a plain server: obfuscation bypassed")
	}
}
