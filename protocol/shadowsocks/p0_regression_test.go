package shadowsocks

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/socks5"
)

func TestTCPConnCloseConcurrentWithReadNoRaceOrDoublePut(t *testing.T) {
	conf := ciphers.AeadCiphersConf["aes-128-gcm"]
	key := bytes.Repeat([]byte{0x22}, conf.KeyLen)

	for iter := 0; iter < 30; iter++ {
		c1, c2 := net.Pipe()
		ss := NewTCPConn(c1, conf, key, &socks5.AddressInfo{
			Type: socks5.AddressTypeIPv4,
			IP:   netip.MustParseAddr("1.1.1.1"),
			Port: 80,
		}).(*TCPConn)

		// Write a valid salt + 1 chunk of 64 bytes from peer c2 so Read fills bufReader.
		go func() {
			salt := bytes.Repeat([]byte{byte(iter + 1)}, conf.SaltLen)
			aead, err := CreateCipher(key, salt, conf)
			if err != nil {
				return
			}
			var nonce [12]byte
			var lenPlain [2]byte
			binary.BigEndian.PutUint16(lenPlain[:], 64)
			var frame []byte
			frame = append(frame, salt...)
			frame = aead.Seal(frame, nonce[:], lenPlain[:], nil)
			common.BytesIncLittleEndian(nonce[:])
			frame = aead.Seal(frame, nonce[:], bytes.Repeat([]byte{'X'}, 64), nil)
			_, _ = c2.Write(frame)
		}()

		// Read only 4 bytes so 60 bytes remain buffered in ss.bufReader.
		small := make([]byte, 4)
		if _, err := ss.Read(small); err != nil {
			t.Fatalf("iter %d: initial small Read: %v", iter, err)
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			buf := make([]byte, 8)
			for i := 0; i < 16; i++ {
				if _, err := ss.Read(buf); err != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			if err := ss.Close(); err != nil {
				t.Errorf("iter %d: Close returned unexpected error: %v", iter, err)
			}
		}()
		wg.Wait()
		_ = c2.Close()

		// Subsequent Close must remain idempotent and subsequent Read must fail.
		if err := ss.Close(); err != nil {
			t.Fatalf("iter %d: second Close: %v", iter, err)
		}
		if _, err := ss.Read(make([]byte, 8)); err == nil {
			t.Fatalf("iter %d: Read after Close succeeded", iter)
		}
		ss.readMutex.Lock()
		leaked := ss.bufReader.data != nil
		ss.readMutex.Unlock()
		if leaked {
			t.Fatalf("iter %d: bufReader buffer was not released after Close", iter)
		}
	}
}

func TestUDPConnWriteToAddrPortUnmapsIPv4(t *testing.T) {
	conf := ciphers.AeadCiphersConf["aes-128-gcm"]
	key := bytes.Repeat([]byte{0x33}, conf.KeyLen)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	u, err := NewUdpConn(c1, conf, key)
	if err != nil {
		t.Fatal(err)
	}
	wireCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 256)
		_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := c2.Read(buf)
		if err == nil {
			wireCh <- append([]byte(nil), buf[:n]...)
		}
	}()

	mapped := netip.MustParseAddrPort("[::ffff:1.2.3.4]:53")
	if _, err := u.WriteToAddrPort([]byte("dns"), mapped); err != nil {
		t.Fatalf("WriteToAddrPort: %v", err)
	}
	wire := <-wireCh
	salt := wire[:conf.SaltLen]
	aead, err := CreateCipher(key, salt, conf)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := aead.Open(nil, ciphers.ZeroNonce[:conf.NonceLen], wire[conf.SaltLen:], nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if socks5.AddressType(plain[0]) != socks5.AddressTypeIPv4 {
		t.Fatalf("mapped IPv4 encoded as ATYP=%d, want IPv4 (%d)", plain[0], socks5.AddressTypeIPv4)
	}
}

func TestUDPConnReadFromAddrPortLargeReplyWithSmallCallerBuf(t *testing.T) {
	conf := ciphers.AeadCiphersConf["aes-256-gcm"]
	key := bytes.Repeat([]byte{0x44}, conf.KeyLen)

	serverPC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer serverPC.Close()

	clientConn, err := net.DialUDP("udp4", nil, serverPC.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer clientConn.Close()

	// Construct a 1900B plaintext payload -> ~1955B on wire (exceeds old
	// 1500+32+259+16=1807B wireSize, fits within the 2048B floor).
	payload := bytes.Repeat([]byte{0xAB}, 1900)
	salt := bytes.Repeat([]byte{0x55}, conf.SaltLen)
	aead, err := CreateCipher(key, salt, conf)
	if err != nil {
		t.Fatal(err)
	}
	plain := make([]byte, 0, 7+len(payload))
	plain = append(plain, byte(socks5.AddressTypeIPv4), 8, 8, 8, 8, 0, 53)
	plain = append(plain, payload...)
	wire := append(append([]byte(nil), salt...), aead.Seal(nil, ciphers.ZeroNonce[:conf.NonceLen], plain, nil)...)

	if _, err := serverPC.WriteToUDP(wire, clientConn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("WriteToUDP: %v", err)
	}

	u, err := NewUdpConn(clientConn, conf, key)
	if err != nil {
		t.Fatal(err)
	}
	_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))

	callerBuf := make([]byte, 1500)
	n, ap, err := u.ReadFromAddrPort(callerBuf)
	var dropped *netproxy.ErrDatagramDropped
	if !errors.As(err, &dropped) || !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("ReadFromAddrPort = (%d, %v, %v), want DatagramDropped(io.ErrShortBuffer) (not AEAD error or silent truncation)", n, ap, err)
	}
	if n != 0 {
		t.Fatalf("read len = %d, want 0", n)
	}
	if ap != netip.MustParseAddrPort("8.8.8.8:53") {
		t.Fatalf("addr = %v, want 8.8.8.8:53", ap)
	}
}

func TestTCPConnZeroLenReadPreservesBufferedPlaintext(t *testing.T) {
	conf := ciphers.AeadCiphersConf["aes-128-gcm"]
	key := bytes.Repeat([]byte{0x66}, conf.KeyLen)

	c1, c2 := net.Pipe()
	defer c2.Close()
	ss := NewTCPConn(c1, conf, key, &socks5.AddressInfo{
		Type: socks5.AddressTypeIPv4,
		IP:   netip.MustParseAddr("1.1.1.1"),
		Port: 80,
	}).(*TCPConn)
	defer ss.Close()

	go func() {
		salt := bytes.Repeat([]byte{0x07}, conf.SaltLen)
		aead, err := CreateCipher(key, salt, conf)
		if err != nil {
			return
		}
		var nonce [12]byte
		var lenPlain [2]byte
		binary.BigEndian.PutUint16(lenPlain[:], 16)
		var frame []byte
		frame = append(frame, salt...)
		frame = aead.Seal(frame, nonce[:], lenPlain[:], nil)
		common.BytesIncLittleEndian(nonce[:])
		frame = aead.Seal(frame, nonce[:], []byte("0123456789abcdef"), nil)
		_, _ = c2.Write(frame)
	}()

	head := make([]byte, 4)
	if _, err := io.ReadFull(ss, head); err != nil {
		t.Fatalf("initial Read: %v", err)
	}
	if n, err := ss.Read(nil); n != 0 || err != nil {
		t.Fatalf("Read(nil) = (%d, %v), want (0, nil)", n, err)
	}
	tail := make([]byte, 12)
	if _, err := io.ReadFull(ss, tail); err != nil {
		t.Fatalf("tail Read: %v", err)
	}
	if string(head)+string(tail) != "0123456789abcdef" {
		t.Fatalf("got %q, want %q", string(head)+string(tail), "0123456789abcdef")
	}
}
