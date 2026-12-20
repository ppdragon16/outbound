package shadowsocks

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/protocol/socks5"
)

func TestTCPConnCloseConcurrentWithReadNoRaceOrDoublePut(t *testing.T) {
	conf := ciphers.AeadCiphersConf["aes-128-gcm"]
	key := bytes.Repeat([]byte{0x22}, conf.KeyLen)

	for iter := 0; iter < 30; iter++ {
		c1, c2 := net.Pipe()
		ss := NewTCPConn(c1, conf, key, &RandomSaltGenerator{}, &socks5.AddressInfo{
			Type: socks5.AddressTypeIPv4,
			IP:   netip.MustParseAddr("1.1.1.1"),
			Port: 80,
		}, nil).(*TCPConn)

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

	u, err := NewUdpConn(c1, conf, key, &RandomSaltGenerator{}, nil)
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
