package client

import (
	"context"
	"net/netip"
	"testing"

	"github.com/daeuniverse/quic-go"
)

type mtuQuicConn struct {
	quic.Connection
	maxDatagram int
	sent        [][]byte
}

func (c *mtuQuicConn) SendDatagram(b []byte) error {
	if len(b) > c.maxDatagram {
		return &quic.DatagramTooLargeError{MaxDataLen: int64(c.maxDatagram)}
	}
	c.sent = append(c.sent, append([]byte(nil), b...))
	return nil
}

func TestUDPWriteToAddrPortRefragmentsOver4096B(t *testing.T) {
	qc := &mtuQuicConn{maxDatagram: 1200}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	u := &udpConn{
		ID:   1,
		conn: qc,
		ctx:  ctx,
	}
	payload := make([]byte, 5000)
	n, err := u.WriteToAddrPort(payload, netip.MustParseAddrPort("1.1.1.1:53"))
	if err != nil {
		t.Fatalf("WriteToAddrPort(5000B) failed: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("written = %d, want %d", n, len(payload))
	}
	if len(qc.sent) < 5 {
		t.Fatalf("expected >= 5 fragments at 1200B MTU, got %d", len(qc.sent))
	}
	for i, pkt := range qc.sent {
		if len(pkt) > 1200 {
			t.Fatalf("fragment %d len %d exceeds 1200", i, len(pkt))
		}
	}
}
