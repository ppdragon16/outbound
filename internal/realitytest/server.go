// Package realitytest provides a minimal RFC 8446 TLS 1.3 mock REALITY server
// for unit and end-to-end tests. It is intentionally only imported by *_test.go
// files so it has zero impact on production binaries.
//
// Unlike Go's stdlib crypto/tls.Server, this helper forces an Ed25519
// CertificateVerify (0x0807) even when browser parrots such as HelloChrome_133
// omit Ed25519 from signature_algorithms, matching real Xray/REALITY servers.
package realitytest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/hkdf"
)

// GenerateKeyPair returns a fresh X25519 server keypair and raw-URL base64 public key.
func GenerateKeyPair(t *testing.T) (priv *ecdh.PrivateKey, pbk string) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
}

// Conn implements net.Conn over a minimal TLS 1.3 AES-128-GCM-SHA256 session.
type Conn struct {
	net.Conn
	alpn string

	rmu, wmu   sync.Mutex
	rAEAD      cipher.AEAD
	rIV        []byte
	rSeq       uint64
	wAEAD      cipher.AEAD
	wIV        []byte
	wSeq       uint64
	readBuf    []byte
	readOffset int
}

// NegotiatedALPN returns the ALPN protocol selected during the handshake.
func (c *Conn) NegotiatedALPN() string { return c.alpn }

// ConnectionState returns a tls.ConnectionState compatible with http2.Server.ServeConn.
func (c *Conn) ConnectionState() tls.ConnectionState {
	return tls.ConnectionState{
		Version:            tls.VersionTLS13,
		CipherSuite:        tls.TLS_AES_128_GCM_SHA256,
		NegotiatedProtocol: c.alpn,
		HandshakeComplete:  true,
	}
}

func (c *Conn) xorNonce(iv []byte, seq uint64, out *[12]byte) {
	copy(out[:], iv)
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], seq)
	for i := range 8 {
		out[4+i] ^= sb[i]
	}
}

func (c *Conn) writeRecord(contentType byte, plaintext []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.wAEAD == nil {
		rec := make([]byte, 5+len(plaintext))
		rec[0], rec[1], rec[2] = contentType, 0x03, 0x03
		binary.BigEndian.PutUint16(rec[3:5], uint16(len(plaintext)))
		copy(rec[5:], plaintext)
		_, err := c.Conn.Write(rec)
		return err
	}
	for len(plaintext) > 0 {
		chunk := plaintext
		if len(chunk) > 16384 {
			chunk = chunk[:16384]
		}
		plaintext = plaintext[len(chunk):]
		inner := make([]byte, len(chunk)+1)
		copy(inner, chunk)
		inner[len(chunk)] = contentType
		ctLen := len(inner) + c.wAEAD.Overhead()
		aad := [5]byte{23, 0x03, 0x03, byte(ctLen >> 8), byte(ctLen)}
		var nonce [12]byte
		c.xorNonce(c.wIV, c.wSeq, &nonce)
		c.wSeq++
		ct := c.wAEAD.Seal(nil, nonce[:], inner, aad[:])
		rec := make([]byte, 5+len(ct))
		copy(rec[:5], aad[:])
		copy(rec[5:], ct)
		if _, err := c.Conn.Write(rec); err != nil {
			return err
		}
	}
	return nil
}

func (c *Conn) readRecord() (byte, []byte, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	var hdr [5]byte
	for {
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, nil, err
		}
		n := int(hdr[3])<<8 | int(hdr[4])
		payload := make([]byte, n)
		if _, err := io.ReadFull(c.Conn, payload); err != nil {
			return 0, nil, err
		}
		if hdr[0] == 20 { // ChangeCipherSpec
			continue
		}
		if c.rAEAD == nil {
			return hdr[0], payload, nil
		}
		var nonce [12]byte
		c.xorNonce(c.rIV, c.rSeq, &nonce)
		c.rSeq++
		plain, err := c.rAEAD.Open(nil, nonce[:], payload, hdr[:])
		if err != nil {
			return 0, nil, err
		}
		for len(plain) > 0 && plain[len(plain)-1] == 0 {
			plain = plain[:len(plain)-1]
		}
		if len(plain) == 0 {
			return 0, nil, fmt.Errorf("realitytest: empty TLS inner plaintext")
		}
		return plain[len(plain)-1], plain[:len(plain)-1], nil
	}
}

func (c *Conn) Read(p []byte) (int, error) {
	if c.readOffset < len(c.readBuf) {
		n := copy(p, c.readBuf[c.readOffset:])
		c.readOffset += n
		if c.readOffset == len(c.readBuf) {
			c.readBuf, c.readOffset = nil, 0
		}
		return n, nil
	}
	for {
		typ, data, err := c.readRecord()
		if err != nil {
			return 0, err
		}
		if typ == 23 {
			n := copy(p, data)
			if n < len(data) {
				c.readBuf, c.readOffset = data[n:], 0
			}
			return n, nil
		}
		if typ == 21 { // alert
			return 0, io.EOF
		}
	}
}

func (c *Conn) Write(p []byte) (int, error) {
	if err := c.writeRecord(23, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Listener wraps a net.Listener and performs REALITY TLS 1.3 handshakes on Accept.
type Listener struct {
	net.Listener
	Priv        *ecdh.PrivateKey
	ShortID     [8]byte
	ALPN        []string
	OnHandshake func(*Conn)
}

func (l *Listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		tc, err := Accept(c, l.Priv, l.ShortID[:], l.ALPN)
		if err != nil {
			_ = c.Close()
			continue
		}
		if l.OnHandshake != nil {
			l.OnHandshake(tc)
		}
		return tc, nil
	}
}

func hkdfExpandLabel(secret []byte, label string, ctx []byte, length int) []byte {
	fullLabel := append([]byte("tls13 "), label...)
	info := binary.BigEndian.AppendUint16(nil, uint16(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, byte(len(ctx)))
	info = append(info, ctx...)
	out := make([]byte, length)
	_, _ = io.ReadFull(hkdf.Expand(sha256.New, secret, info), out)
	return out
}

func hkdfExtract(salt, ikm []byte) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	h := hmac.New(sha256.New, salt)
	h.Write(ikm)
	return h.Sum(nil)
}

func trafficAEAD(secret []byte) (cipher.AEAD, []byte) {
	key := hkdfExpandLabel(secret, "key", nil, 16)
	iv := hkdfExpandLabel(secret, "iv", nil, 12)
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	return aead, iv
}

func makeHS(msgType byte, body []byte) []byte {
	out := make([]byte, 4+len(body))
	out[0], out[1], out[2], out[3] = msgType, byte(len(body)>>16), byte(len(body)>>8), byte(len(body))
	copy(out[4:], body)
	return out
}

func readClientHello(r io.Reader) ([]byte, error) {
	var hs []byte
	var hdr [5]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		if hdr[0] != 22 {
			return nil, fmt.Errorf("realitytest: unexpected TLS record type %d", hdr[0])
		}
		n := int(hdr[3])<<8 | int(hdr[4])
		payload := make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}
		hs = append(hs, payload...)
		if len(hs) >= 4 {
			hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if len(hs) >= 4+hsLen {
				return hs[:4+hsLen], nil
			}
		}
	}
}

func parseClientHello(hs []byte) (random, sid, x25519Pub []byte, clientALPN []string, err error) {
	if len(hs) < 4+35 {
		return nil, nil, nil, nil, fmt.Errorf("realitytest: ClientHello too short")
	}
	body := hs[4:]
	random = body[2:34]
	pos := 34
	sidLen := int(body[pos])
	pos++
	if pos+sidLen+2 > len(body) {
		return nil, nil, nil, nil, fmt.Errorf("realitytest: truncated ClientHello sid")
	}
	sid = body[pos : pos+sidLen]
	pos += sidLen
	csLen := int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2 + csLen
	if pos+1 > len(body) {
		return nil, nil, nil, nil, fmt.Errorf("realitytest: truncated ClientHello ciphers")
	}
	cmLen := int(body[pos])
	pos += 1 + cmLen
	if pos+2 > len(body) {
		return nil, nil, nil, nil, fmt.Errorf("realitytest: truncated ClientHello extensions")
	}
	extLen := int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2
	for end := min(pos+extLen, len(body)); pos+4 <= end; {
		et := binary.BigEndian.Uint16(body[pos:])
		el := int(binary.BigEndian.Uint16(body[pos+2:]))
		pos += 4
		switch et {
		case 0x0010: // ALPN
			if el >= 2 && pos+el <= end {
				l := int(binary.BigEndian.Uint16(body[pos:]))
				for ap, aEnd := pos+2, min(pos+2+l, pos+el); ap < aEnd; {
					pl := int(body[ap])
					ap++
					if ap+pl <= aEnd {
						clientALPN = append(clientALPN, string(body[ap:ap+pl]))
					}
					ap += pl
				}
			}
		case 0x0033: // key_share
			if el >= 2 && pos+el <= end {
				ksLen := int(binary.BigEndian.Uint16(body[pos:]))
				for kp, kEnd := pos+2, min(pos+2+ksLen, pos+el); kp+4 <= kEnd; {
					g := binary.BigEndian.Uint16(body[kp:])
					kl := int(binary.BigEndian.Uint16(body[kp+2:]))
					kp += 4
					if g == 0x001d && kl == 32 && kp+kl <= kEnd {
						x25519Pub = body[kp : kp+kl]
					}
					kp += kl
				}
			}
		}
		pos += el
	}
	if len(x25519Pub) != 32 {
		return nil, nil, nil, nil, fmt.Errorf("realitytest: no X25519 key share")
	}
	return random, sid, x25519Pub, clientALPN, nil
}

// Accept authenticates a REALITY ClientHello (including fragmented ClientHellos)
// and completes a TLS 1.3 handshake using an Ed25519 certificate signed by
// HMAC-SHA512(authKey, ed25519Pub).
func Accept(c net.Conn, priv *ecdh.PrivateKey, wantSID []byte, serverALPN []string) (*Conn, error) {
	hs, err := readClientHello(c)
	if err != nil {
		return nil, err
	}
	random, sid, xPub, clientALPN, err := parseClientHello(hs)
	if err != nil {
		return nil, err
	}
	cPub, err := ecdh.X25519().NewPublicKey(xPub)
	if err != nil {
		return nil, err
	}
	authShared, err := priv.ECDH(cPub)
	if err != nil {
		return nil, err
	}
	authKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, authShared, random[:20], []byte("REALITY")), authKey); err != nil {
		return nil, err
	}
	aad := append([]byte(nil), hs...)
	clear(aad[39:71])
	block, _ := aes.NewCipher(authKey)
	aead, _ := cipher.NewGCM(block)
	var want [8]byte
	copy(want[:], wantSID)
	plain, err := aead.Open(nil, random[20:], sid, aad)
	if err != nil || len(plain) != 16 || !bytes.Equal(plain[8:16], want[:]) {
		return nil, fmt.Errorf("realitytest: auth failed: %v", err)
	}

	var pickedALPN string
	for _, sa := range serverALPN {
		for _, ca := range clientALPN {
			if sa == ca {
				pickedALPN = sa
				break
			}
		}
		if pickedALPN != "" {
			break
		}
	}

	sEph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ecdheShared, err := sEph.ECDH(cPub)
	if err != nil {
		return nil, err
	}

	var sRand [32]byte
	_, _ = rand.Read(sRand[:])
	shBody := append([]byte{0x03, 0x03}, sRand[:]...)
	shBody = append(shBody, byte(len(sid)))
	shBody = append(shBody, sid...)
	shBody = binary.BigEndian.AppendUint16(shBody, tls.TLS_AES_128_GCM_SHA256)
	shBody = append(shBody, 0)
	var shExts []byte
	shExts = binary.BigEndian.AppendUint16(shExts, 0x002b) // supported_versions
	shExts = binary.BigEndian.AppendUint16(shExts, 2)
	shExts = binary.BigEndian.AppendUint16(shExts, 0x0304)
	shExts = binary.BigEndian.AppendUint16(shExts, 0x0033) // key_share
	shExts = binary.BigEndian.AppendUint16(shExts, 36)
	shExts = binary.BigEndian.AppendUint16(shExts, 0x001d)
	shExts = binary.BigEndian.AppendUint16(shExts, 32)
	shExts = append(shExts, sEph.PublicKey().Bytes()...)
	shBody = binary.BigEndian.AppendUint16(shBody, uint16(len(shExts)))
	shBody = append(shBody, shExts...)
	shMsg := makeHS(2, shBody)

	tc := &Conn{Conn: c, alpn: pickedALPN}
	if err := tc.writeRecord(22, shMsg); err != nil {
		return nil, err
	}
	_ = tc.writeRecord(20, []byte{1})

	tr := sha256.New()
	tr.Write(hs)
	tr.Write(shMsg)

	zeros := make([]byte, sha256.Size)
	early := hkdfExtract(zeros, zeros)
	hsSec := hkdfExtract(hkdfExpandLabel(early, "derived", sha256.New().Sum(nil), sha256.Size), ecdheShared)
	thHello := tr.Sum(nil)
	cHS := hkdfExpandLabel(hsSec, "c hs traffic", thHello, sha256.Size)
	sHS := hkdfExpandLabel(hsSec, "s hs traffic", thHello, sha256.Size)
	tc.rAEAD, tc.rIV = trafficAEAD(cHS)
	tc.wAEAD, tc.wIV = trafficAEAD(sHS)

	var eeExts []byte
	if pickedALPN != "" {
		al := append([]byte{byte(len(pickedALPN))}, pickedALPN...)
		eeExts = binary.BigEndian.AppendUint16(eeExts, 0x0010)
		eeExts = binary.BigEndian.AppendUint16(eeExts, uint16(2+len(al)))
		eeExts = binary.BigEndian.AppendUint16(eeExts, uint16(len(al)))
		eeExts = append(eeExts, al...)
	}
	eeMsg := makeHS(8, append(binary.BigEndian.AppendUint16(nil, uint16(len(eeExts))), eeExts...))
	tr.Write(eeMsg)
	if err := tc.writeRecord(22, eeMsg); err != nil {
		return nil, err
	}

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "reality.internal"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, edPub, edPriv)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha512.New, authKey)
	mac.Write(edPub)
	copy(der[len(der)-sha512.Size:], mac.Sum(nil))
	cl := append([]byte{byte(len(der) >> 16), byte(len(der) >> 8), byte(len(der))}, der...)
	cl = binary.BigEndian.AppendUint16(cl, 0)
	cb := append([]byte{0, byte(len(cl) >> 16), byte(len(cl) >> 8), byte(len(cl))}, cl...)
	certMsg := makeHS(11, cb)
	tr.Write(certMsg)
	if err := tc.writeRecord(22, certMsg); err != nil {
		return nil, err
	}

	toSign := append(bytes.Repeat([]byte{0x20}, 64), []byte("TLS 1.3, server CertificateVerify\x00")...)
	toSign = append(toSign, tr.Sum(nil)...)
	sig := ed25519.Sign(edPriv, toSign)
	cv := binary.BigEndian.AppendUint16(nil, 0x0807)
	cv = binary.BigEndian.AppendUint16(cv, uint16(len(sig)))
	cv = append(cv, sig...)
	cvMsg := makeHS(15, cv)
	tr.Write(cvMsg)
	if err := tc.writeRecord(22, cvMsg); err != nil {
		return nil, err
	}

	hf := hmac.New(sha256.New, hkdfExpandLabel(sHS, "finished", nil, sha256.Size))
	hf.Write(tr.Sum(nil))
	finMsg := makeHS(20, hf.Sum(nil))
	tr.Write(finMsg)
	if err := tc.writeRecord(22, finMsg); err != nil {
		return nil, err
	}

	thFin := tr.Sum(nil)
	if typ, rec, err := tc.readRecord(); err != nil || typ != 22 || len(rec) < 4 || rec[0] != 20 {
		return nil, fmt.Errorf("realitytest: expected client Finished, got typ=%d err=%v", typ, err)
	}

	master := hkdfExtract(hkdfExpandLabel(hsSec, "derived", sha256.New().Sum(nil), sha256.Size), zeros)
	tc.rAEAD, tc.rIV = trafficAEAD(hkdfExpandLabel(master, "c ap traffic", thFin, sha256.Size))
	tc.rSeq = 0
	tc.wAEAD, tc.wIV = trafficAEAD(hkdfExpandLabel(master, "s ap traffic", thFin, sha256.Size))
	tc.wSeq = 0
	return tc, nil
}
