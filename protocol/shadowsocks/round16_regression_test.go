package shadowsocks

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/netproxy"
)

type packetReplayConn struct {
	net.Conn
	pkt []byte
}

func (c *packetReplayConn) Write(p []byte) (int, error) {
	c.pkt = append(c.pkt[:0], p...)
	return len(p), nil
}

func (c *packetReplayConn) Read(p []byte) (int, error) {
	return copy(p, c.pkt), nil
}

func TestUDPConnReadFromShortBufferReturnsDatagramDropped(t *testing.T) {
	conf := ciphers.AeadCiphersConf["aes-128-gcm"]
	key := bytes.Repeat([]byte{0x42}, conf.KeyLen)
	wire := &packetReplayConn{}

	writer, err := NewUdpConn(wire, conf, key, &RandomSaltGenerator{}, nil)
	if err != nil {
		t.Fatalf("NewUdpConn(writer): %v", err)
	}
	reader, err := NewUdpConn(wire, conf, key, &RandomSaltGenerator{}, nil)
	if err != nil {
		t.Fatalf("NewUdpConn(reader): %v", err)
	}

	ap := netip.MustParseAddrPort("1.1.1.1:53")
	payload := bytes.Repeat([]byte("A"), 64)
	if _, err := writer.WriteToAddrPort(payload, ap); err != nil {
		t.Fatalf("WriteToAddrPort: %v", err)
	}

	shortBuf := make([]byte, 16)
	n, gotAP, err := reader.ReadFromAddrPort(shortBuf)
	var dropped *netproxy.ErrDatagramDropped
	if !errors.As(err, &dropped) || !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("ReadFromAddrPort(short) = (%d, %v, %v), want DatagramDropped(io.ErrShortBuffer)", n, gotAP, err)
	}
	if n != 0 || gotAP != ap {
		t.Fatalf("ReadFromAddrPort(short) = (%d, %v), want (0, %v)", n, gotAP, ap)
	}

	// Reading into a sufficiently sized buffer still succeeds intact.
	fullBuf := make([]byte, len(payload))
	n, gotAP, err = reader.ReadFromAddrPort(fullBuf)
	if err != nil || n != len(payload) || gotAP != ap || !bytes.Equal(fullBuf[:n], payload) {
		t.Fatalf("ReadFromAddrPort(full) = (%d, %v, %v), want full payload", n, gotAP, err)
	}
}
