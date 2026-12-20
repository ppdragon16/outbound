package shadowsocksr

import (
	"bytes"
	"encoding/binary"
	"sync"
	"testing"

	"github.com/daeuniverse/outbound/transport/shadowsocksr/internal/crypto"
	"github.com/daeuniverse/outbound/transport/shadowsocksr/obfs"
	"github.com/daeuniverse/outbound/transport/shadowsocksr/proto"
)

func TestTLS12TicketAuthConcurrentEncodeDecodeAndSplitRecord(t *testing.T) {
	o := obfs.NewObfs("tls1.2_ticket_auth").New()
	o.SetServerInfo(&obfs.ServerInfo{
		Host: "example.com",
		Port: 443,
		Key:  bytes.Repeat([]byte{0x11}, 16),
	})
	o.SetData(o.GetData())

	// Drive handshake to status 8: Encode(0->1) -> Encode(nil, 1->8).
	if _, err := o.Encode([]byte("init")); err != nil {
		t.Fatalf("handshake step 0: %v", err)
	}
	if _, err := o.Encode(nil); err != nil {
		t.Fatalf("handshake step 1: %v", err)
	}

	// Verify split TLS record across two Decode calls is NOT corrupted (previously
	// unread aliased recvBuffer and Reset+Write overwrote its first 5 bytes).
	payload := []byte("split-record-payload-1234567890")
	rec := append([]byte{0x17, 0x03, 0x03, 0, byte(len(payload))}, payload...)
	p1, _, err := o.Decode(rec[:10])
	if err != nil || len(p1) != 0 {
		t.Fatalf("first split Decode = (%q, %v), want empty nil", p1, err)
	}
	p2, _, err := o.Decode(rec[10:])
	if err != nil || !bytes.Equal(p2, payload) {
		t.Fatalf("second split Decode = (%q, %v), want (%q, nil)", p2, err, payload)
	}

	// Concurrent Encode and Decode must not race on a shared buffer.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			if _, err := o.Encode([]byte("outgoing-data")); err != nil {
				t.Errorf("Encode: %v", err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			got, _, err := o.Decode(rec)
			if err != nil || !bytes.Equal(got, payload) {
				t.Errorf("Decode: (%q, %v)", got, err)
				return
			}
		}
	}()
	wg.Wait()
}

func TestAuthProtocolsBoundsAndZeroMssNoPanicOrLoop(t *testing.T) {
	// 1. auth_chain_a: TcpMss <= Overhead must not infinite-loop in Encode.
	ac := proto.NewProtocol("auth_chain_a")
	ac.InitWithServerInfo(&proto.ServerInfo{
		Key:      bytes.Repeat([]byte{0x22}, 16),
		IV:       bytes.Repeat([]byte{0x33}, 16),
		Overhead: 4,
		TcpMss:   0, // would previously make unitSize = -4 -> infinite loop!
	})
	ac.SetData(ac.GetData())
	out, err := ac.Encode(bytes.Repeat([]byte("A"), 2000))
	if err != nil || len(out) == 0 {
		t.Fatalf("auth_chain_a Encode with TcpMss=0: (%d, %v)", len(out), err)
	}

	// 2. auth_sha1_v4: malformed packet with pos > length-4 must return error, not panic.
	sv4 := proto.NewProtocol("auth_sha1_v4")
	sv4.InitWithServerInfo(&proto.ServerInfo{
		Key: bytes.Repeat([]byte{0x44}, 16),
		IV:  bytes.Repeat([]byte{0x55}, 16),
	})
	sv4.SetData(sv4.GetData())
	// Craft a frame of length 10 with valid CRC32 & Adler32, but plainData[4] = 200 -> pos=204 > length-4.
	bad := make([]byte, 10)
	binary.BigEndian.PutUint16(bad[0:2], 10)
	crc := crypto.CalcCRC32(bad, 2)
	binary.LittleEndian.PutUint16(bad[2:4], uint16(crc&0xFFFF))
	bad[4] = 200
	adler := crypto.CalcAdler32(bad[:6])
	binary.LittleEndian.PutUint32(bad[6:10], adler)

	if _, _, err := sv4.Decode(bad); err == nil {
		t.Fatal("auth_sha1_v4 Decode accepted malformed pos > length-4")
	}
}
