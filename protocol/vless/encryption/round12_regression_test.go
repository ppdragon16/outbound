package encryption

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

type splitTimeoutConn struct {
	net.Conn
	chunks [][]byte
	idx    int
}

func (c *splitTimeoutConn) Read(b []byte) (int, error) {
	if c.idx >= len(c.chunks) {
		return 0, os.ErrDeadlineExceeded
	}
	chunk := c.chunks[c.idx]
	c.idx++
	if chunk == nil {
		return 0, os.ErrDeadlineExceeded
	}
	n := copy(b, chunk)
	return n, nil
}

func (c *splitTimeoutConn) Write(b []byte) (int, error)      { return len(b), nil }
func (c *splitTimeoutConn) Close() error                     { return nil }
func (c *splitTimeoutConn) LocalAddr() net.Addr              { return nil }
func (c *splitTimeoutConn) RemoteAddr() net.Addr             { return nil }
func (c *splitTimeoutConn) SetDeadline(time.Time) error      { return nil }
func (c *splitTimeoutConn) SetReadDeadline(time.Time) error  { return nil }
func (c *splitTimeoutConn) SetWriteDeadline(time.Time) error { return nil }

func TestCommonConnPartialServerRandomTimeoutDoesNotLosePrefixOrPanic(t *testing.T) {
	unitedKey := bytes.Repeat([]byte{0x42}, 32)
	serverRandom := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	// Build a single encrypted record after the 16-byte serverRandom, wrapped
	// in XorConn's 5-byte header CTR encryption.
	serverAEAD := NewAEAD(serverRandom, unitedKey, true)
	payload := []byte("hello-0rtt")
	header := make([]byte, 5)
	EncodeHeader(header, len(payload)+16)
	ct := serverAEAD.Seal(nil, nil, payload, header)
	ctr := NewCTR(unitedKey, serverRandom)
	encHeader := append([]byte(nil), header...)
	ctr.XORKeyStream(encHeader, encHeader)

	raw := &splitTimeoutConn{
		chunks: [][]byte{
			serverRandom[:6], // partial serverRandom
			nil,              // read timeout mid-serverRandom!
			serverRandom[6:], // remainder of serverRandom
			append(encHeader, ct...),
		},
	}
	xc := &XorConn{Conn: raw, InSkip: 16}
	cc := NewCommonConn(xc, true)
	cc.UnitedKey = unitedKey

	buf := make([]byte, 64)
	if _, err := cc.Read(buf); err != os.ErrDeadlineExceeded {
		t.Fatalf("first Read err = %v, want os.ErrDeadlineExceeded", err)
	}
	n, err := cc.Read(buf)
	if err != nil {
		t.Fatalf("second Read after partial serverRandom timeout failed: %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("payload = %q, want %q", buf[:n], payload)
	}
}

type eofAfterChunkConn struct {
	net.Conn
	chunks [][]byte
	idx    int
}

func (c *eofAfterChunkConn) Read(b []byte) (int, error) {
	if c.idx >= len(c.chunks) {
		return 0, io.EOF
	}
	n := copy(b, c.chunks[c.idx])
	c.idx++
	return n, nil
}
func (c *eofAfterChunkConn) Write(b []byte) (int, error)      { return len(b), nil }
func (c *eofAfterChunkConn) Close() error                     { return nil }
func (c *eofAfterChunkConn) LocalAddr() net.Addr              { return nil }
func (c *eofAfterChunkConn) RemoteAddr() net.Addr             { return nil }
func (c *eofAfterChunkConn) SetDeadline(time.Time) error      { return nil }
func (c *eofAfterChunkConn) SetReadDeadline(time.Time) error  { return nil }
func (c *eofAfterChunkConn) SetWriteDeadline(time.Time) error { return nil }

func TestCommonConnTruncatedServerRandomReturnsUnexpectedEOF(t *testing.T) {
	raw := &eofAfterChunkConn{
		chunks: [][]byte{{1, 2, 3, 4, 5}},
	}
	cc := NewCommonConn(raw, true)
	cc.UnitedKey = bytes.Repeat([]byte{0x42}, 32)

	buf := make([]byte, 32)
	_, err := cc.Read(buf)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("Read on truncated serverRandom err = %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestXorConnMissingPeerCTRDoesNotReturnUndecryptedBytes(t *testing.T) {
	raw := &eofAfterChunkConn{
		chunks: [][]byte{[]byte("0123456789ABCDEFsecret")},
	}
	xc := &XorConn{Conn: raw, InSkip: 16}

	buf := make([]byte, 64)
	n, err := xc.Read(buf)
	if err == nil {
		t.Fatal("Read with nil PeerCTR unexpectedly succeeded")
	}
	if n != 16 {
		t.Fatalf("Read returned n = %d, want 16 (only skipped prefix, not undecrypted tail)", n)
	}
}
