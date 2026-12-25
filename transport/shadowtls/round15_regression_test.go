package shadowtls

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

func makeTestAppDataRecord(key, payload []byte, update bool) []byte {
	h := hmac.New(sha1.New, key)
	_, _ = h.Write(payload)
	tag := h.Sum(nil)[:hmacSize]
	if update {
		_, _ = h.Write(tag)
	}
	rec := make([]byte, tlsHMACHeaderSize+len(payload))
	rec[0] = applicationData
	rec[1] = 3
	rec[2] = 3
	binary.BigEndian.PutUint16(rec[3:tlsHeaderSize], uint16(hmacSize+len(payload)))
	copy(rec[tlsHeaderSize:tlsHMACHeaderSize], tag)
	copy(rec[tlsHMACHeaderSize:], payload)
	return rec
}

func TestVerifiedConnReleasesReadBufferOnIgnoreAndErrors(t *testing.T) {
	t.Run("ignored decoy record releases readBuffer before reading next record", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		ignoreKey := []byte("decoy-server-key")
		verifyKey := []byte("real-server-key")

		vc := newVerifiedConn(
			c1,
			hmac.New(sha1.New, []byte("client-key")),
			hmac.New(sha1.New, verifyKey),
			hmac.New(sha1.New, ignoreKey),
		)
		defer vc.Close()

		// Write a decoy applicationData record matching hmacIgnore followed by a real record.
		decoy := makeTestAppDataRecord(ignoreKey, []byte("post-handshake-new-session-ticket"), false)
		realPayload := []byte("verified-app-payload")
		realRec := makeTestAppDataRecord(verifyKey, realPayload, true)

		errCh := make(chan error, 1)
		go func() {
			if _, err := c2.Write(decoy); err != nil {
				errCh <- err
				return
			}
			_, err := c2.Write(realRec)
			errCh <- err
		}()

		buf := make([]byte, len(realPayload))
		n, err := io.ReadFull(vc, buf)
		if err != nil {
			t.Fatalf("ReadFull failed: %v", err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("server write failed: %v", err)
		}
		if !bytes.Equal(buf[:n], realPayload) {
			t.Fatalf("got %q, want %q", buf[:n], realPayload)
		}
		vc.readMu.Lock()
		leaked := vc.readBuffer != nil
		vc.readMu.Unlock()
		if leaked {
			t.Fatal("readBuffer remained non-nil after consuming record")
		}
	})

	t.Run("alert record releases readBuffer", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		vc := newVerifiedConn(
			c1,
			hmac.New(sha1.New, []byte("c")),
			hmac.New(sha1.New, []byte("s")),
			nil,
		)
		defer vc.Close()

		go func() {
			_, _ = c2.Write([]byte{alert, 3, 3, 0, 2, 2, 0})
		}()

		if _, err := vc.Read(make([]byte, 16)); err == nil {
			t.Fatal("expected error on remote alert")
		}
		vc.readMu.Lock()
		leaked := vc.readBuffer != nil
		vc.readMu.Unlock()
		if leaked {
			t.Fatal("readBuffer leaked on alert record")
		}
	})

	t.Run("bad HMAC releases readBuffer", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		vc := newVerifiedConn(
			c1,
			hmac.New(sha1.New, []byte("c")),
			hmac.New(sha1.New, []byte("expected-key")),
			nil,
		)
		defer vc.Close()

		go func() {
			_, _ = c2.Write(makeTestAppDataRecord([]byte("wrong-key"), []byte("bad"), true))
			// Drain alert sent by vc.sendAlert() so Pipe write does not block.
			_, _ = io.Copy(io.Discard, c2)
		}()

		if _, err := vc.Read(make([]byte, 16)); err == nil {
			t.Fatal("expected verification error on bad HMAC")
		}
		vc.readMu.Lock()
		leaked := vc.readBuffer != nil
		vc.readMu.Unlock()
		if leaked {
			t.Fatal("readBuffer leaked on HMAC verification failure")
		}
	})
}
