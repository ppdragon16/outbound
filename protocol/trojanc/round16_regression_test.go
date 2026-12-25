package trojanc

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/daeuniverse/outbound/protocol/socks5"
)

type scriptedWriteConn struct {
	net.Conn
	buf     bytes.Buffer
	plan    []struct {
		n   int
		err error
	}
	step int
}

func (c *scriptedWriteConn) Write(p []byte) (int, error) {
	if c.step < len(c.plan) {
		op := c.plan[c.step]
		c.step++
		n := min(op.n, len(p))
		c.buf.Write(p[:n])
		return n, op.err
	}
	return c.buf.Write(p)
}

func testTrojanConn(underlay net.Conn, network string) *Conn {
	addr := &socks5.AddressInfo{
		Type: socks5.AddressTypeIPv4,
		IP:   netip.MustParseAddr("1.2.3.4"),
		Port: 443,
	}
	pass := bytes.Repeat([]byte{'a'}, 56)
	return NewConn(underlay, addr, network, pass).(*Conn)
}

func TestTrojanConnWriteZeroByteErrorAndPartialCounts(t *testing.T) {
	timeoutErr := errors.New("write timeout")

	// 1. 0-byte handshake failure leaves onceWrite=false and writeBroken=false; retry succeeds.
	sc := &scriptedWriteConn{
		plan: []struct {
			n   int
			err error
		}{{n: 0, err: timeoutErr}},
	}
	c := testTrojanConn(sc, "tcp")
	if n, err := c.Write([]byte("hello")); n != 0 || !errors.Is(err, timeoutErr) {
		t.Fatalf("0-byte handshake Write = (%d, %v), want (0, %v)", n, err, timeoutErr)
	}
	if c.onceWrite || c.writeBroken {
		t.Fatalf("0-byte error mutated state: onceWrite=%v writeBroken=%v", c.onceWrite, c.writeBroken)
	}
	if n, err := c.Write([]byte("hello")); err != nil || n != 5 {
		t.Fatalf("retry Write after 0-byte timeout = (%d, %v), want (5, nil)", n, err)
	}
	if !c.onceWrite {
		t.Fatal("expected onceWrite=true after retry")
	}

	// 2. Partial handshake write past header reports exact payload bytes written and latches writeBroken.
	// Header len = 56 (pass) + 2 (CRLF) + 1 (cmd) + 7 (IPv4+port) + 2 (CRLF) = 68 bytes.
	sc2 := &scriptedWriteConn{
		plan: []struct {
			n   int
			err error
		}{{n: 71, err: timeoutErr}}, // 68B header + 3B payload
	}
	c2 := testTrojanConn(sc2, "tcp")
	n, err := c2.Write([]byte("abcdef"))
	if n != 3 || !errors.Is(err, timeoutErr) {
		t.Fatalf("partial handshake Write = (%d, %v), want (3, %v)", n, err, timeoutErr)
	}
	if !c2.writeBroken {
		t.Fatal("expected partial handshake write to latch writeBroken")
	}

	// 3. Steady-state TCP partial write returns exact bytes written without poisoning TCP stream.
	sc3 := &scriptedWriteConn{
		plan: []struct {
			n   int
			err error
		}{
			{n: 100, err: nil},     // handshake succeeds
			{n: 4, err: timeoutErr}, // steady-state partial write
		},
	}
	c3 := testTrojanConn(sc3, "tcp")
	if _, err := c3.Write([]byte("init")); err != nil {
		t.Fatalf("init Write: %v", err)
	}
	if n, err := c3.Write([]byte("0123456789")); n != 4 || !errors.Is(err, timeoutErr) {
		t.Fatalf("steady TCP partial Write = (%d, %v), want (4, %v)", n, err, timeoutErr)
	}
	if c3.writeBroken {
		t.Fatal("steady TCP partial write must not poison writeBroken")
	}

	// 4. Steady-state UDP partial write latches writeBroken because packet framing is desynced.
	sc4 := &scriptedWriteConn{
		plan: []struct {
			n   int
			err error
		}{
			{n: 100, err: nil},
			{n: 4, err: timeoutErr},
		},
	}
	c4 := testTrojanConn(sc4, "udp")
	if _, err := c4.Write([]byte("init")); err != nil {
		t.Fatalf("init UDP Write: %v", err)
	}
	if n, err := c4.Write([]byte("0123456789")); n != 4 || !errors.Is(err, timeoutErr) {
		t.Fatalf("steady UDP partial Write = (%d, %v), want (4, %v)", n, err, timeoutErr)
	}
	if !c4.writeBroken {
		t.Fatal("steady UDP partial write must latch writeBroken")
	}
}
