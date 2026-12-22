package shadowsocks_2022

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/socks5"
)

func TestSS2022UDPSpoofedPacketDoesNotPoisonCacheAndWrapsDatagramDropped(t *testing.T) {
	conf := ciphers.Aead2022CiphersConf["2022-blake3-aes-128-gcm"]
	psk := make([]byte, conf.KeyLen)
	_, _ = rand.Read(psk)
	blkEnc, err := conf.NewBlockCipher(psk)
	if err != nil {
		t.Fatal(err)
	}
	blkDec, err := conf.NewBlockCipher(psk)
	if err != nil {
		t.Fatal(err)
	}

	serverPC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer serverPC.Close()
	clientConn, err := net.DialUDP("udp4", nil, serverPC.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()

	u, err := NewUdpConn(clientConn, conf, blkEnc, blkDec, [][]byte{psk}, psk, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))

	// Helper to craft a valid server UDP packet with serverSessionID.
	buildValid := func(srvSess [8]byte, pktID uint64, payload []byte) []byte {
		var hdr [16]byte
		copy(hdr[:8], srvSess[:])
		binary.BigEndian.PutUint64(hdr[8:16], pktID)
		nonce := make([]byte, 12)
		copy(nonce, hdr[4:16])

		var encHdr [16]byte
		blkEnc.Encrypt(encHdr[:], hdr[:])

		aead, err := CreateCipher(psk, srvSess[:], conf)
		if err != nil {
			t.Fatal(err)
		}
		plain := make([]byte, 0, 19+7+len(payload))
		plain = append(plain, HeaderTypeServerStream)
		plain = binary.BigEndian.AppendUint64(plain, uint64(time.Now().Unix()))
		plain = append(plain, u.sessionID[:]...)
		plain = binary.BigEndian.AppendUint16(plain, 0) // paddingLen = 0
		plain = append(plain, byte(socks5.AddressTypeIPv4), 8, 8, 8, 8, 0, 53)
		plain = append(plain, payload...)
		return append(encHdr[:], aead.Seal(nil, nonce, plain, nil)...)
	}

	srvSess := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	// 1. Prime cache with a valid packet.
	if _, err := serverPC.WriteToUDP(buildValid(srvSess, 1, []byte("ok1")), clientConn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, ap, err := u.ReadFromAddrPort(buf)
	if err != nil || string(buf[:n]) != "ok1" || ap != netip.MustParseAddrPort("8.8.8.8:53") {
		t.Fatalf("valid packet 1 = (%q, %v, %v)", string(buf[:n]), ap, err)
	}

	// 2. Send a spoofed packet with garbage ciphertext (different decrypted sessionID).
	spoof := make([]byte, 48)
	_, _ = rand.Read(spoof)
	if _, err := serverPC.WriteToUDP(spoof, clientConn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	_, _, err = u.ReadFromAddrPort(buf)
	var dropped *netproxy.ErrDatagramDropped
	if !errors.As(err, &dropped) {
		t.Fatalf("spoofed packet err = %v, want *netproxy.ErrDatagramDropped", err)
	}
	u.lastReadMu.Lock()
	gotCached := u.lastReadSessionID
	u.lastReadMu.Unlock()
	if gotCached != srvSess {
		t.Fatalf("spoofed packet poisoned lastReadSessionID: got %x, want %x", gotCached, srvSess)
	}

	// 3. Concurrent reads under -race must not race on lastReadCipher/lastReadSessionID.
	for i := range 8 {
		_, _ = serverPC.WriteToUDP(buildValid(srvSess, uint64(i+2), []byte("ok")), clientConn.LocalAddr().(*net.UDPAddr))
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b := make([]byte, 64)
			for range 4 {
				_, _, _ = u.ReadFromAddrPort(b)
			}
		}()
	}
	wg.Wait()
}
