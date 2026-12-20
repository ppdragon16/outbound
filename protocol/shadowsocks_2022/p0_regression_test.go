package shadowsocks_2022

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/shadowsocks"
	"github.com/daeuniverse/outbound/protocol/socks5"
)

type slowUnblockConn struct {
	net.Conn
	readEntered chan struct{}
	releaseRead chan struct{}
	closeCalls  int
	mu          sync.Mutex
}

func (c *slowUnblockConn) Read(b []byte) (int, error) {
	select {
	case <-c.readEntered:
	default:
		close(c.readEntered)
	}
	<-c.releaseRead
	return 0, net.ErrClosed
}

func (c *slowUnblockConn) SetReadDeadline(time.Time) error { return nil }

func (c *slowUnblockConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeCalls++
	if c.closeCalls > 1 {
		return net.ErrClosed
	}
	return nil
}

func TestTCPConnCloseReturnsNilAndNoReadRace(t *testing.T) {
	conf := ciphers.Aead2022CiphersConf["2022-blake3-aes-128-gcm"]
	psk := bytes.Repeat([]byte{0x44}, conf.KeyLen)

	// 1. Normal Close must return nil (not net.ErrClosed from double c.Conn.Close()).
	c1, c2 := net.Pipe()
	defer c2.Close()
	conn := NewTCPConn(c1, conf, [][]byte{psk}, psk, &shadowsocks.RandomSaltGenerator{}, &socks5.AddressInfo{
		Type: socks5.AddressTypeIPv4,
		IP:   netip.MustParseAddr("1.1.1.1"),
		Port: 443,
	}, nil)
	if err := conn.Close(); err != nil {
		t.Fatalf("first Close returned %v, want nil", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("second Close returned %v, want nil", err)
	}

	// 2. Close while Read is stuck in underlying Read must neither hang nor race on bufReader.
	stub := &slowUnblockConn{
		readEntered: make(chan struct{}),
		releaseRead: make(chan struct{}),
	}
	ss := NewTCPConn(stub, conf, [][]byte{psk}, psk, &shadowsocks.RandomSaltGenerator{}, &socks5.AddressInfo{
		Type: socks5.AddressTypeIPv4,
		IP:   netip.MustParseAddr("1.1.1.1"),
		Port: 443,
	}, nil).(*TCPConn)

	readDone := make(chan error, 1)
	go func() {
		_, err := ss.Read(make([]byte, 32))
		readDone <- err
	}()
	<-stub.readEntered

	// Close must return promptly with nil even while Read is still blocked.
	if err := ss.Close(); err != nil {
		t.Fatalf("Close with active Read returned %v, want nil", err)
	}
	stub.mu.Lock()
	calls := stub.closeCalls
	stub.mu.Unlock()
	if calls != 1 {
		t.Fatalf("underlying Conn.Close called %d times, want 1", calls)
	}

	// Now unblock Read and verify clean exit with no race.
	close(stub.releaseRead)
	select {
	case <-readDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Read did not exit after unblock")
	}
}

func TestUdpConnClientSessionIDVerificationAndUnmap(t *testing.T) {
	conf := ciphers.Aead2022CiphersConf["2022-blake3-aes-128-gcm"]
	psk := bytes.Repeat([]byte{0x55}, conf.KeyLen)
	encBlock, err := conf.NewBlockCipher(psk)
	if err != nil {
		t.Fatal(err)
	}
	decBlock, err := conf.NewBlockCipher(psk)
	if err != nil {
		t.Fatal(err)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	u, err := NewUdpConn(c1, conf, encBlock, decBlock, [][]byte{psk}, psk, nil)
	if err != nil {
		t.Fatal(err)
	}

	buildServerPacket := func(clientSessionID [8]byte, payload []byte) []byte {
		var serverSessionID [8]byte
		copy(serverSessionID[:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
		var sep [16]byte
		copy(sep[:8], serverSessionID[:])
		binary.BigEndian.PutUint64(sep[8:16], 1)

		var sepEnc [16]byte
		encBlock.Encrypt(sepEnc[:], sep[:])

		aead, err := CreateCipher(psk, serverSessionID[:], conf)
		if err != nil {
			t.Fatal(err)
		}
		var body []byte
		body = append(body, HeaderTypeServerStream)
		var ts [8]byte
		binary.BigEndian.PutUint64(ts[:], uint64(time.Now().Unix()))
		body = append(body, ts[:]...)
		body = append(body, clientSessionID[:]...)
		body = append(body, 0, 0) // padding length = 0
		body = append(body, byte(socks5.AddressTypeIPv4), 8, 8, 8, 8, 0, 53)
		body = append(body, payload...)

		return aead.Seal(sepEnc[:], sep[4:16], body, nil)
	}

	// 1. Mismatched client_session_id must be rejected with ErrFailAuth,
	//    and ReadFrom must return a nil net.Addr (not a typed-nil *net.UDPAddr).
	wrongID := u.sessionID
	wrongID[0] ^= 0xFF
	badPkt := buildServerPacket(wrongID, []byte("spoofed"))
	go func() { _, _ = c2.Write(badPkt) }()

	_, addr, err := u.ReadFrom(make([]byte, 64))
	if !errors.Is(err, protocol.ErrFailAuth) {
		t.Fatalf("ReadFrom with wrong client_session_id err = %v, want protocol.ErrFailAuth", err)
	}
	if addr != nil {
		t.Fatalf("ReadFrom on error returned non-nil addr %#v", addr)
	}

	// 2. Matching client_session_id must succeed.
	goodPkt := buildServerPacket(u.sessionID, []byte("legit"))
	go func() { _, _ = c2.Write(goodPkt) }()

	buf := make([]byte, 64)
	n, from, err := u.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom with matching client_session_id failed: %v", err)
	}
	if string(buf[:n]) != "legit" || from.String() != "8.8.8.8:53" {
		t.Fatalf("got (%q, %v), want (%q, 8.8.8.8:53)", buf[:n], from, "legit")
	}

	// 3. IPv4-in-IPv6 mapped address in WriteToAddrPort must encode as IPv4 (ATYP=1).
	wireCh := make(chan []byte, 1)
	go func() {
		w := make([]byte, 256)
		n, err := c2.Read(w)
		if err == nil {
			wireCh <- append([]byte(nil), w[:n]...)
		}
	}()
	mapped := netip.MustParseAddrPort("[::ffff:1.2.3.4]:53")
	if _, err := u.WriteToAddrPort([]byte("hi"), mapped); err != nil {
		t.Fatalf("WriteToAddrPort(mapped): %v", err)
	}
	wire := <-wireCh
	var sep [16]byte
	decBlock.Decrypt(sep[:], wire[:16])
	ciph, err := CreateCipher(psk, sep[:8], conf)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := ciph.Open(nil, sep[4:16], wire[16:], nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if socks5.AddressType(plain[11]) != socks5.AddressTypeIPv4 {
		t.Fatalf("mapped IPv4 encoded as ATYP=%d, want IPv4 (%d)", plain[11], socks5.AddressTypeIPv4)
	}
}
