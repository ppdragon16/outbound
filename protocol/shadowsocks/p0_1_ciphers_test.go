package shadowsocks

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/protocol/socks5"
)

func TestNewAEADCiphersTCPMultiChunkAndUDP(t *testing.T) {
	for _, method := range []string{"aes-192-gcm", "xchacha20-ietf-poly1305"} {
		t.Run(method, func(t *testing.T) {
			conf := ciphers.AeadCiphersConf[method]
			if conf == nil {
				t.Fatalf("cipher %q not registered", method)
			}
			masterKey := common.EVPBytesToKey("secret-password", conf.KeyLen)

			// TCP round-trip with >260 chunks to verify nonce carry across byte 0.
			cConn, sConn := net.Pipe()
			defer cConn.Close()
			defer sConn.Close()

			addrInfo, err := socks5.AddressFromString("1.2.3.4:443")
			if err != nil {
				t.Fatal(err)
			}
			client := NewTCPConn(cConn, conf, masterKey, addrInfo)

			const numChunks = 270
			errCh := make(chan error, 1)
			go func() {
				salt := make([]byte, conf.SaltLen)
				if _, err := io.ReadFull(sConn, salt); err != nil {
					errCh <- err
					return
				}
				rc, err := CreateCipher(masterKey, salt, conf)
				if err != nil {
					errCh <- err
					return
				}
				nonce := make([]byte, conf.NonceLen)
				lenBuf := make([]byte, 2+conf.TagLen)
				for i := range numChunks {
					if _, err := io.ReadFull(sConn, lenBuf); err != nil {
						errCh <- err
						return
					}
					lp, err := rc.Open(lenBuf[:0], nonce, lenBuf, nil)
					if err != nil {
						errCh <- err
						return
					}
					common.BytesIncLittleEndian(nonce)
					plen := int(binary.BigEndian.Uint16(lp))
					payload := make([]byte, plen+conf.TagLen)
					if _, err := io.ReadFull(sConn, payload); err != nil {
						errCh <- err
						return
					}
					plain, err := rc.Open(payload[:0], nonce, payload, nil)
					if err != nil {
						errCh <- err
						return
					}
					common.BytesIncLittleEndian(nonce)
					if i == 0 {
						// Skip SOCKS5 target header (1 + 4 + 2 = 7 bytes).
						plain = plain[7:]
					}
					want := []byte{byte(i), byte(i >> 8)}
					if !bytes.Equal(plain, want) {
						errCh <- io.ErrUnexpectedEOF
						return
					}
				}
				errCh <- nil
			}()

			for i := range numChunks {
				if _, err := client.Write([]byte{byte(i), byte(i >> 8)}); err != nil {
					t.Fatalf("write chunk %d: %v", i, err)
				}
			}
			if err := <-errCh; err != nil {
				t.Fatalf("server verify: %v", err)
			}

			// UDP round-trip
			cu, su := net.Pipe()
			defer cu.Close()
			defer su.Close()
			udpClient, err := NewUdpConn(cu, conf, masterKey)
			if err != nil {
				t.Fatal(err)
			}
			udpServer, err := NewUdpConn(su, conf, masterKey)
			if err != nil {
				t.Fatal(err)
			}

			msg := []byte("hello-new-aead-udp")
			dst := netip.MustParseAddrPort("8.8.8.8:53")
			go func() {
				_, _ = udpClient.WriteToAddrPort(msg, dst)
			}()
			buf := make([]byte, 128)
			n, gotAP, err := udpServer.ReadFromAddrPort(buf)
			if err != nil {
				t.Fatalf("udp read: %v", err)
			}
			if gotAP != dst || !bytes.Equal(buf[:n], msg) {
				t.Fatalf("udp got (%v, %q), want (%v, %q)", gotAP, buf[:n], dst, msg)
			}
		})
	}
}
