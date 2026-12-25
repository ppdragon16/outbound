package shadowsocks

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/daeuniverse/outbound/ciphers"
)

type shortWriteConn struct {
	net.Conn
}

func (shortWriteConn) Write(p []byte) (int, error) {
	if len(p) > 1 {
		return len(p) - 1, nil
	}
	return 0, nil
}

func TestUDPConnRejectsInvalidAddrPortAndShortWrite(t *testing.T) {
	conf := ciphers.AeadCiphersConf["aes-128-gcm"]
	c, err := NewUdpConn(shortWriteConn{}, conf, make([]byte, conf.KeyLen), &RandomSaltGenerator{}, nil)
	if err != nil {
		t.Fatalf("NewUdpConn: %v", err)
	}

	// Zero netip.AddrPort must return an error, not panic in As16().
	if _, err := c.WriteToAddrPort([]byte("hi"), netip.AddrPort{}); err == nil {
		t.Fatal("expected error for invalid netip.AddrPort")
	}

	// Short write from underlay must surface io.ErrShortWrite.
	_, err = c.WriteToAddrPort([]byte("hello"), netip.MustParseAddrPort("1.1.1.1:53"))
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("expected io.ErrShortWrite, got %v", err)
	}
}
