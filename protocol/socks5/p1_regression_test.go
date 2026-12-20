package socks5

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
)

func TestPktConnShortIPv6PacketDoesNotPanicAndUnmapsIPv4(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	pc := &PktConn{Conn: c1}

	// 1. Short IPv6 datagrams (10..21 bytes) must return DatagramDropped, never panic.
	for _, pktLen := range []int{10, 15, 21} {
		pkt := make([]byte, pktLen)
		pkt[3] = 0x04 // ATYP IPv6
		go func(p []byte) { _, _ = c2.Write(p) }(pkt)

		var dropped *netproxy.ErrDatagramDropped
		_, addr, err := pc.ReadFrom(make([]byte, 64))
		if !errors.As(err, &dropped) {
			t.Fatalf("len=%d: ReadFrom err = %v, want *netproxy.ErrDatagramDropped", pktLen, err)
		}
		if addr != nil {
			t.Fatalf("len=%d: ReadFrom on error returned non-nil addr %#v", pktLen, addr)
		}
	}

	// 2. IPv4-in-IPv6 mapped address in WriteToAddrPort must encode as IPv4 (ATYP 0x01).
	wireCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 64)
		n, err := c2.Read(buf)
		if err == nil {
			wireCh <- append([]byte(nil), buf[:n]...)
		}
	}()
	mapped := netip.MustParseAddrPort("[::ffff:1.2.3.4]:53")
	if _, err := pc.WriteToAddrPort([]byte("dns"), mapped); err != nil {
		t.Fatalf("WriteToAddrPort(mapped): %v", err)
	}
	wire := <-wireCh
	if len(wire) < 10 || wire[3] != 0x01 {
		t.Fatalf("mapped IPv4 encoded as ATYP=%#x (len=%d), want 0x01", wire[3], len(wire))
	}
}
