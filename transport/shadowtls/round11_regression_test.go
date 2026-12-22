package shadowtls

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"net"
	"testing"
)

func buildSignedAppRecord(macKey []byte, payload []byte) []byte {
	mac := hmac.New(sha1.New, macKey)
	mac.Write(payload)
	sum := mac.Sum(nil)[:4]

	rec := make([]byte, tlsHMACHeaderSize+len(payload))
	rec[0] = applicationData
	rec[1], rec[2] = 3, 3
	binary.BigEndian.PutUint16(rec[3:5], uint16(4+len(payload)))
	copy(rec[5:9], sum)
	copy(rec[9:], payload)
	return rec
}

func TestShadowTLSv3EmptyApplicationDataDoesNotReturnZeroNil(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	key := []byte("verify-key")
	// Construct a verifiedConn whose hmacVerify matches buildSignedAppRecord.
	// Note: verifyApplicationData feeds the 4-byte tag into hmacVerify on success,
	// so compute the two consecutive records with the same running HMAC state.
	sendHMAC := hmac.New(sha1.New, key)
	makeRec := func(payload []byte) []byte {
		h := hmac.New(sha1.New, key)
		// Actually reuse the exact same running state via Reset-free write:
		_ = h
		sendHMAC.Write(payload)
		sum := sendHMAC.Sum(nil)[:4]
		sendHMAC.Write(sum)
		rec := make([]byte, tlsHMACHeaderSize+len(payload))
		rec[0] = applicationData
		rec[1], rec[2] = 3, 3
		binary.BigEndian.PutUint16(rec[3:5], uint16(4+len(payload)))
		copy(rec[5:9], sum)
		copy(rec[9:], payload)
		return rec
	}

	vc := newVerifiedConn(c1, hmac.New(sha1.New, key), hmac.New(sha1.New, key), nil)
	go func() {
		_, _ = c2.Write(makeRec(nil))
		_, _ = c2.Write(makeRec([]byte("after-empty")))
	}()

	buf := make([]byte, 32)
	n, err := vc.Read(buf)
	if err != nil {
		t.Fatalf("Read error: %v", err)
	}
	if n == 0 || string(buf[:n]) != "after-empty" {
		t.Fatalf("Read = (%d, %q), want (11, \"after-empty\")", n, string(buf[:n]))
	}
}
