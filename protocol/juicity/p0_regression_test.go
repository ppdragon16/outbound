package juicity

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha1"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/quic-go"
)

func TestFastHKDFSHA1MatchesStdlib(t *testing.T) {
	cases := []struct {
		name   string
		secret []byte
		salt   []byte
		info   []byte
		keyLen int
	}{
		{
			name:   "chacha20_32b_salt",
			secret: bytes.Repeat([]byte{0x42}, 32),
			salt:   bytes.Repeat([]byte{0x13}, 32),
			info:   ciphers.JuicityReusedInfo,
			keyLen: 32,
		},
		{
			name:   "aes128_16b_key",
			secret: []byte("master-secret-key-0123456789"),
			salt:   []byte("0123456789abcdef"),
			info:   ciphers.JuicityReusedInfo,
			keyLen: 16,
		},
		{
			name:   "full_two_blocks_40b",
			secret: []byte("secret-value"),
			salt:   []byte("salt-value"),
			info:   []byte("juicity-info"),
			keyLen: 40,
		},
		{
			name:   "salt_longer_than_sha1_block",
			secret: bytes.Repeat([]byte{0xAB}, 32),
			salt:   bytes.Repeat([]byte{0xCD}, 80),
			info:   ciphers.JuicityReusedInfo,
			keyLen: 32,
		},
		{
			name:   "empty_salt",
			secret: []byte("secret-with-empty-salt"),
			salt:   nil,
			info:   ciphers.JuicityReusedInfo,
			keyLen: 32,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want, err := hkdf.Key(sha1.New, tc.secret, tc.salt, string(tc.info), tc.keyLen)
			if err != nil {
				t.Fatalf("stdlib hkdf.Key: %v", err)
			}
			got := make([]byte, tc.keyLen)
			ciphers.FastHKDFSHA1(tc.secret, tc.salt, tc.info, got)
			if !bytes.Equal(got, want) {
				t.Fatalf("FastHKDFSHA1 mismatch:\n got: %x\nwant: %x", got, want)
			}
		})
	}

	// Verify encryptJuicityUDP / decryptJuicityUDP interop with a standard
	// RFC 5869 HKDF-SHA1 derived AEAD cipher.
	masterKey := bytes.Repeat([]byte{0x77}, CipherConf.KeyLen)
	salt := bytes.Repeat([]byte{0x55}, CipherConf.SaltLen)
	plaintext := []byte("hello standard juicity server")

	wire, err := encryptJuicityUDP(masterKey, plaintext, salt, CipherConf)
	if err != nil {
		t.Fatalf("encryptJuicityUDP: %v", err)
	}
	defer pool.PutBuffer(wire)

	stdSubKey, err := hkdf.Key(sha1.New, masterKey, salt, string(ciphers.JuicityReusedInfo), CipherConf.KeyLen)
	if err != nil {
		t.Fatalf("hkdf.Key: %v", err)
	}
	stdAEAD, err := CipherConf.NewCipher(stdSubKey)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	opened, err := stdAEAD.Open(nil, ciphers.ZeroNonce[:CipherConf.NonceLen], wire[CipherConf.SaltLen:], nil)
	if err != nil {
		t.Fatalf("standard HKDF AEAD failed to decrypt encryptJuicityUDP output: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("decrypted plaintext = %q, want %q", opened, plaintext)
	}

	wireCopy := append([]byte(nil), wire...)
	decrypted, err := decryptJuicityUDP(masterKey, wireCopy, CipherConf)
	if err != nil {
		t.Fatalf("decryptJuicityUDP: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decryptJuicityUDP = %q, want %q", decrypted, plaintext)
	}
}

func TestTransportPacketConnSharedCloseKeepsTransportAlive(t *testing.T) {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	tr := &quic.Transport{Conn: socket}
	defer func() {
		_ = tr.Close()
		_ = socket.Close()
	}()

	pc := &TransportPacketConn{
		Transport:       tr,
		sharedTransport: true,
		proxyAddr:       socket.LocalAddr().(*net.UDPAddr),
		tgt:             netip.MustParseAddrPort("127.0.0.1:53"),
		masterKey:       bytes.Repeat([]byte{0x11}, CipherConf.KeyLen),
		firstIv:         bytes.Repeat([]byte{0x22}, CipherConf.SaltLen),
	}

	// Setting an expired write deadline on a shared TransportPacketConn must
	// not poison writes on the shared underlying socket.
	if err := pc.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	if _, err := pc.WriteToAddrPort([]byte("late"), pc.tgt); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("WriteToAddrPort with expired deadline = %v, want os.ErrDeadlineExceeded", err)
	}
	if err := pc.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatalf("clear SetWriteDeadline: %v", err)
	}

	// Start a blocked reader, then close the shared TransportPacketConn.
	readErrCh := make(chan error, 1)
	go func() {
		_, _, err := pc.ReadFromAddrPort(make([]byte, 1500))
		readErrCh <- err
	}()
	time.Sleep(50 * time.Millisecond)

	if err := pc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-readErrCh:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("blocked ReadFromAddrPort returned %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not unblock in-flight ReadFromAddrPort on shared TransportPacketConn")
	}

	// Subsequent reads and writes must fail with net.ErrClosed.
	if _, _, err := pc.ReadFromAddrPort(make([]byte, 64)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("post-Close ReadFromAddrPort = %v, want net.ErrClosed", err)
	}
	if _, err := pc.WriteToAddrPort([]byte("after-close"), pc.tgt); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("post-Close WriteToAddrPort = %v, want net.ErrClosed", err)
	}

	// The shared quic.Transport and UDP socket must remain alive and able to
	// receive and send traffic for other connections on the dialer.
	peer, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("peer listen: %v", err)
	}
	defer peer.Close()

	// Non-QUIC packet (first two bytes 0x00, 0x00).
	pkt := append([]byte{0x00, 0x00}, []byte("still-alive")...)
	if _, err := peer.WriteTo(pkt, socket.LocalAddr()); err != nil {
		t.Fatalf("peer WriteTo: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	buf := make([]byte, 128)
	n, _, err := tr.ReadNonQUICPacket(ctx, buf)
	if err != nil {
		t.Fatalf("shared Transport died after TransportPacketConn.Close(): %v", err)
	}
	if !bytes.Equal(buf[:n], pkt) {
		t.Fatalf("shared Transport received %x, want %x", buf[:n], pkt)
	}
	if _, err := tr.WriteTo([]byte("reply"), peer.LocalAddr()); err != nil {
		t.Fatalf("shared Transport WriteTo failed after close/deadline: %v", err)
	}
}

func TestMetadataPackToLongDomainNoWrap(t *testing.T) {
	for _, domainLen := range []int{252, 253, 254, 255} {
		hostname := strings.Repeat("d", domainLen)
		m := &Metadata{
			Metadata: protocol.Metadata{
				Type:     protocol.MetadataTypeDomain,
				Hostname: hostname,
				Port:     0x1234,
			},
			Network: "tcp",
		}
		buf := make([]byte, m.Len())
		n := m.PackTo(buf)
		if n != 4+domainLen {
			t.Fatalf("domainLen %d: PackTo returned %d, want %d", domainLen, n, 4+domainLen)
		}
		if buf[0] != 3 || buf[1] != byte(domainLen) {
			t.Fatalf("domainLen %d: header corrupted: buf[0]=%d buf[1]=%d", domainLen, buf[0], buf[1])
		}

		var got Metadata
		unpacked, err := got.Unpack(bytes.NewReader(buf))
		if err != nil {
			t.Fatalf("domainLen %d: Unpack: %v", domainLen, err)
		}
		if unpacked != n {
			t.Fatalf("domainLen %d: Unpack returned %d, want %d", domainLen, unpacked, n)
		}
		if got.Hostname != hostname || got.Port != 0x1234 || got.Type != protocol.MetadataTypeDomain {
			t.Fatalf("domainLen %d: round-trip mismatch: type=%v len=%d port=%#x", domainLen, got.Type, len(got.Hostname), got.Port)
		}
	}
}

type rwFakeStream struct {
	quic.Stream
	mu     sync.Mutex
	r      *bytes.Reader
	w      bytes.Buffer
	writes int
}

func (s *rwFakeStream) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.r == nil {
		return 0, io.EOF
	}
	return s.r.Read(p)
}

func (s *rwFakeStream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes++
	return s.w.Write(p)
}

func (s *rwFakeStream) SetWriteDeadline(time.Time) error { return nil }
func (s *rwFakeStream) CancelRead(quic.StreamErrorCode)  {}
func (s *rwFakeStream) Close() error                     { return nil }

func TestStreamConnReadReqHeaderAndErrorPersistence(t *testing.T) {
	// 1. Valid client request header + payload must unpack cleanly on server Conn.
	clientMeta := &Metadata{
		Metadata: protocol.Metadata{
			Type:     protocol.MetadataTypeDomain,
			Hostname: "example.com",
			Port:     443,
			IsClient: true,
		},
		Network: "tcp",
	}
	clientStream := &rwFakeStream{}
	clientConn := NewConn(clientStream, clientMeta, nil, nil, nil)
	if _, err := clientConn.Write([]byte("hello")); err != nil {
		t.Fatalf("client Write: %v", err)
	}

	serverStream := &rwFakeStream{r: bytes.NewReader(clientStream.w.Bytes())}
	serverConn := NewConn(serverStream, &Metadata{}, nil, nil, nil)
	buf := make([]byte, 16)
	n, err := serverConn.Read(buf)
	if err != nil {
		t.Fatalf("server Read with valid header failed: %v", err)
	}
	if string(buf[:n]) != "hello" {
		t.Fatalf("server payload = %q, want %q", buf[:n], "hello")
	}
	if serverConn.Metadata.Network != "tcp" || serverConn.Metadata.Hostname != "example.com" || serverConn.Metadata.Port != 443 {
		t.Fatalf("unexpected unpacked metadata: %+v", serverConn.Metadata)
	}

	// 2. Invalid header must fail on first Read and persist the error on subsequent Reads.
	badStream := &rwFakeStream{r: bytes.NewReader([]byte{0xFF, 0x01, 0x02, 0x03, 0x04, 0x05})}
	badConn := NewConn(badStream, &Metadata{}, nil, nil, nil)
	if _, err := badConn.Read(buf); err == nil {
		t.Fatal("first Read on invalid header unexpectedly succeeded")
	}
	if _, err := badConn.Read(buf); err == nil {
		t.Fatal("second Read on invalid header did not persist readInitErr")
	}
}

func TestStreamConnInitialFlushTimerStoppedOnCloseAndWrite(t *testing.T) {
	meta := func() *Metadata {
		return &Metadata{
			Metadata: protocol.Metadata{
				Type:       protocol.MetadataTypeIPv4,
				CachedAddr: netip.MustParseAddr("1.1.1.1"),
				Port:       443,
				IsClient:   true,
			},
			Network: "tcp",
		}
	}

	// Case 1: Close stops the timer before it fires.
	s1 := &rwFakeStream{}
	c1 := NewConn(s1, meta(), nil, nil, nil)
	c1.startInitialFlushTimer()
	if err := c1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	s1.mu.Lock()
	w1 := s1.writes
	s1.mu.Unlock()
	if w1 != 0 {
		t.Fatalf("timer wrote %d times after Close, want 0", w1)
	}

	// Case 2: Write stops the timer; header is written once with payload.
	s2 := &rwFakeStream{}
	c2 := NewConn(s2, meta(), nil, nil, nil)
	c2.startInitialFlushTimer()
	if _, err := c2.Write([]byte("hi")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	s2.mu.Lock()
	w2 := s2.w.Len()
	s2.mu.Unlock()
	wantLen := 1 + meta().Len() + 2
	if w2 != wantLen {
		t.Fatalf("stream wrote %d bytes, want %d", w2, wantLen)
	}

	// Case 3: No Write arrives within 100ms; timer flushes the header once.
	s3 := &rwFakeStream{}
	c3 := NewConn(s3, meta(), nil, nil, nil)
	c3.startInitialFlushTimer()
	time.Sleep(160 * time.Millisecond)
	s3.mu.Lock()
	w3 := s3.w.Len()
	s3.mu.Unlock()
	if w3 != 1+meta().Len() {
		t.Fatalf("flushed header bytes = %d, want %d", w3, 1+meta().Len())
	}
	_ = c3.Close()
}

func TestPacketConnWriteCloseRaceUnmapAndOversize(t *testing.T) {
	// 1. IPv4-in-IPv6 mapped address must encode as IPv4 (type 1), not IPv6 (type 4).
	s := &rwFakeStream{}
	pc := newScratchTestPacketConn(t, s)
	mapped := netip.MustParseAddrPort("[::ffff:1.2.3.4]:53")
	if _, err := pc.WriteToAddrPort([]byte("dns"), mapped); err != nil {
		t.Fatalf("WriteToAddrPort(mapped): %v", err)
	}
	wire := s.w.Bytes()
	if len(wire) == 0 || wire[0] != 1 {
		t.Fatalf("mapped IPv4 encoded as metadata type %d, want 1 (IPv4)", wire[0])
	}

	// 2. Oversized payload (> 65535) must return DatagramDropped instead of truncating uint16.
	oversize := make([]byte, math.MaxUint16+1)
	var dropped *netproxy.ErrDatagramDropped
	if _, err := pc.WriteToAddrPort(oversize, netip.MustParseAddrPort("1.1.1.1:53")); !errors.As(err, &dropped) {
		t.Fatalf("oversize WriteToAddrPort err = %v, want *netproxy.ErrDatagramDropped", err)
	}
	_ = pc.Close()

	// 3. Concurrent WriteToAddrPort vs Close must never leak writeScratch after Close.
	for i := 0; i < 32; i++ {
		fs := &rwFakeStream{}
		pconn := newScratchTestPacketConn(t, fs)
		ap := netip.MustParseAddrPort("1.1.1.1:53")
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if _, err := pconn.WriteToAddrPort([]byte("payload"), ap); err != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			_ = pconn.Close()
		}()
		wg.Wait()

		pconn.writeMu.Lock()
		leaked := pconn.writeScratch != nil
		pconn.writeMu.Unlock()
		if leaked {
			t.Fatalf("iteration %d: writeScratch was allocated after Close and leaked", i)
		}
	}
}
