package shadowsocks_2022

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/socks5"
	"golang.org/x/crypto/chacha20poly1305"
)

func TestChaCha2022RejectsMultiPSKEIH(t *testing.T) {
	k1 := make([]byte, 32)
	k2 := make([]byte, 32)
	_, _ = rand.Read(k1)
	_, _ = rand.Read(k2)
	pw := base64.StdEncoding.EncodeToString(k1) + ":" + base64.StdEncoding.EncodeToString(k2)
	_, err := NewDialer(nil, protocol.Header{
		ProxyAddress: "127.0.0.1:8388",
		Cipher:       "2022-blake3-chacha20-poly1305",
		Password:     pw,
	})
	if err == nil {
		t.Fatal("expected multi-PSK EIH rejection for 2022-blake3-chacha20-poly1305")
	}
}

func TestChaCha2022UDPRoundTripAndValidation(t *testing.T) {
	conf := ciphers.Aead2022CiphersConf["2022-blake3-chacha20-poly1305"]
	if conf == nil {
		t.Fatal("2022-blake3-chacha20-poly1305 not registered")
	}
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)
	aead, err := chacha20poly1305.NewX(psk)
	if err != nil {
		t.Fatal(err)
	}

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	uc, err := NewUdpConn(cConn, conf, nil, nil, [][]byte{psk}, psk)
	if err != nil {
		t.Fatal(err)
	}

	dst := netip.MustParseAddrPort("1.1.1.1:53")
	payload := []byte("dns-query-payload")

	writeErr := make(chan error, 1)
	go func() {
		_, err := uc.WriteToAddrPort(payload, dst)
		writeErr <- err
	}()

	wire := make([]byte, 2048)
	n, err := sConn.Read(wire)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-writeErr; err != nil {
		t.Fatal(err)
	}
	if n < xchachaNonceSize+16+11+7+len(payload)+conf.TagLen {
		t.Fatalf("unexpected wire length %d", n)
	}

	plain, err := aead.Open(nil, wire[:xchachaNonceSize], wire[xchachaNonceSize:n], nil)
	if err != nil {
		t.Fatalf("decrypt client packet: %v", err)
	}
	clientSessionID := plain[:8]
	if plain[16] != HeaderTypeClientStream {
		t.Fatalf("client header type = %d, want %d", plain[16], HeaderTypeClientStream)
	}
	if !bytes.Equal(plain[27+7:], payload) {
		t.Fatalf("payload = %q, want %q", plain[27+7:], payload)
	}

	buildServerPacket := func(sessID []byte, ts uint64, resp []byte) []byte {
		var p []byte
		p = append(p, 9, 9, 9, 9, 9, 9, 9, 9)   // server session ID
		p = binary.BigEndian.AppendUint64(p, 1) // packet ID
		p = append(p, HeaderTypeServerStream)
		p = binary.BigEndian.AppendUint64(p, ts)
		p = append(p, sessID...)
		p = binary.BigEndian.AppendUint16(p, 0) // paddingLen
		p = append(p, byte(socks5.AddressTypeIPv4), 1, 1, 1, 1, 0, 53)
		p = append(p, resp...)
		nonce := make([]byte, xchachaNonceSize)
		_, _ = rand.Read(nonce)
		return append(nonce, aead.Seal(nil, nonce, p, nil)...)
	}

	// Valid response
	wantResp := []byte("dns-answer")
	goodPkt := buildServerPacket(clientSessionID, uint64(time.Now().Unix()), wantResp)
	go func() { _, _ = sConn.Write(goodPkt) }()
	recvBuf := make([]byte, 256)
	rn, gotAP, err := uc.ReadFromAddrPort(recvBuf)
	if err != nil {
		t.Fatalf("read good packet: %v", err)
	}
	if gotAP != dst || !bytes.Equal(recvBuf[:rn], wantResp) {
		t.Fatalf("got (%v, %q), want (%v, %q)", gotAP, recvBuf[:rn], dst, wantResp)
	}

	// Bad client session ID must be dropped
	badSess := make([]byte, 8)
	copy(badSess, clientSessionID)
	badSess[0] ^= 0xff
	badSessPkt := buildServerPacket(badSess, uint64(time.Now().Unix()), wantResp)
	go func() { _, _ = sConn.Write(badSessPkt) }()
	var dropped *netproxy.ErrDatagramDropped
	if _, _, err := uc.ReadFromAddrPort(recvBuf); !errors.As(err, &dropped) {
		t.Fatalf("expected ErrDatagramDropped for bad client_session_id, got %v", err)
	}

	// Stale timestamp must be dropped
	stalePkt := buildServerPacket(clientSessionID, uint64(time.Now().Add(-2*time.Minute).Unix()), wantResp)
	go func() { _, _ = sConn.Write(stalePkt) }()
	if _, _, err := uc.ReadFromAddrPort(recvBuf); !errors.As(err, &dropped) {
		t.Fatalf("expected ErrDatagramDropped for stale timestamp, got %v", err)
	}
}

func TestChaCha2022TCPRoundTrip(t *testing.T) {
	conf := ciphers.Aead2022CiphersConf["2022-blake3-chacha20-poly1305"]
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)
	pw := base64.StdEncoding.EncodeToString(psk)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		defer conn.Close()
		salt := make([]byte, conf.SaltLen)
		if _, err := io.ReadFull(conn, salt); err != nil {
			srvErr <- err
			return
		}
		rc, err := CreateCipher(psk, salt, conf)
		if err != nil {
			srvErr <- err
			return
		}
		nonce := make([]byte, conf.NonceLen)
		// Decrypt fixed-length header (1 + 8 + 2 = 11 bytes + tag)
		fHdr := make([]byte, 11+conf.TagLen)
		if _, err := io.ReadFull(conn, fHdr); err != nil {
			srvErr <- err
			return
		}
		plainHdr, err := rc.Open(fHdr[:0], nonce, fHdr, nil)
		if err != nil {
			srvErr <- err
			return
		}
		if plainHdr[0] != HeaderTypeClientStream {
			srvErr <- errors.New("unexpected TCP header type")
			return
		}
		srvErr <- nil
	}()

	d, err := NewDialer(&directTestDialer{}, protocol.Header{
		ProxyAddress: ln.Addr().String(),
		Cipher:       "2022-blake3-chacha20-poly1305",
		Password:     pw,
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := d.DialContext(t.Context(), "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("server failed: %v", err)
	}
}

type directTestDialer struct{}

func (directTestDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}
func (directTestDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}
func (directTestDialer) Connect() error    { return nil }
func (directTestDialer) Disconnect() error { return nil }
func (directTestDialer) Alive() bool       { return true }

func TestChaCha2022UDPSteadyStateAllocs(t *testing.T) {
	conf := ciphers.Aead2022CiphersConf["2022-blake3-chacha20-poly1305"]
	psk := make([]byte, 32)
	_, _ = rand.Read(psk)
	aead, err := chacha20poly1305.NewX(psk)
	if err != nil {
		t.Fatal(err)
	}
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	uc, err := NewUdpConn(cConn, conf, nil, nil, [][]byte{psk}, psk)
	if err != nil {
		t.Fatal(err)
	}
	dst := netip.MustParseAddrPort("1.1.1.1:53")
	payload := []byte("0123456789abcdef")

	go func() {
		wire := make([]byte, 2048)
		plain := make([]byte, 2048)
		respPlain := make([]byte, 2048)
		respWire := make([]byte, 2048)
		for {
			n, err := sConn.Read(wire)
			if err != nil {
				return
			}
			dec, err := aead.Open(plain[:0], wire[:xchachaNonceSize], wire[xchachaNonceSize:n], nil)
			if err != nil {
				return
			}
			clientSess := dec[:8]
			// server_sess(8)+pkt_id(8)+type(1)+ts(8)+client_sess(8)+pad(2)+addr(7)+payload
			copy(respPlain[0:8], []byte{1, 2, 3, 4, 5, 6, 7, 8})
			binary.BigEndian.PutUint64(respPlain[8:16], 1)
			respPlain[16] = HeaderTypeServerStream
			binary.BigEndian.PutUint64(respPlain[17:25], uint64(time.Now().Unix()))
			copy(respPlain[25:33], clientSess)
			binary.BigEndian.PutUint16(respPlain[33:35], 0)
			copy(respPlain[35:42], []byte{byte(socks5.AddressTypeIPv4), 1, 1, 1, 1, 0, 53})
			pLen := copy(respPlain[42:], dec[27+7:])
			copy(respWire[:xchachaNonceSize], wire[:xchachaNonceSize])
			sealed := aead.Seal(respWire[xchachaNonceSize:xchachaNonceSize], respWire[:xchachaNonceSize], respPlain[:42+pLen], nil)
			if _, err := sConn.Write(respWire[:xchachaNonceSize+len(sealed)]); err != nil {
				return
			}
		}
	}()

	buf := make([]byte, 256)
	if _, err := uc.WriteToAddrPort(payload, dst); err != nil {
		t.Fatal(err)
	}
	if _, _, err := uc.ReadFromAddrPort(buf); err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(50, func() {
		if _, err := uc.WriteToAddrPort(payload, dst); err != nil {
			t.Fatal(err)
		}
		if _, _, err := uc.ReadFromAddrPort(buf); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("2022-blake3-chacha20-poly1305 UDP WriteTo+ReadFrom allocs = %v, want 0", allocs)
	}
}
