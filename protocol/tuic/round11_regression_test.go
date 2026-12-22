package tuic

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/tuic/common"
	"github.com/daeuniverse/quic-go"
)

type mtuLimitingQuicConn struct {
	quic.Connection
	maxDatagram int
	sent        [][]byte
}

func (c *mtuLimitingQuicConn) SendDatagram(b []byte) error {
	if len(b) > c.maxDatagram {
		return &quic.DatagramTooLargeError{MaxDataLen: int64(c.maxDatagram)}
	}
	c.sent = append(c.sent, append([]byte(nil), b...))
	return nil
}

func TestWriteToAddrPortLocalDeadlineDoesNotTearDownSharedQuicConn(t *testing.T) {
	var tornDown atomic.Int32
	q := &quicStreamPacketConn{
		quicConn:              &mtuLimitingQuicConn{maxDatagram: 1200},
		udpRelayMode:          common.NATIVE,
		maxUdpRelayPacketSize: 1200,
		incomingPackets:       NewPackets(4),
		readDeadline:          protocol.MakeDeadline(),
		writeDeadline:         protocol.MakeDeadline(),
		deferQuicConnFn: func(_ quic.Connection, err error) {
			if err != nil {
				tornDown.Add(1)
			}
		},
	}
	defer q.writeDeadline.Set(time.Time{})

	_ = q.SetWriteDeadline(time.Now().Add(-time.Second))
	_, err := q.WriteToAddrPort([]byte("hello"), netip.MustParseAddrPort("1.1.1.1:53"))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("err = %v, want os.ErrDeadlineExceeded", err)
	}
	if tornDown.Load() != 0 {
		t.Fatalf("deferQuicConnFn called %d times on local write deadline, want 0", tornDown.Load())
	}

	_ = q.SetWriteDeadline(time.Time{})
	q.closed.Store(true)
	_, err = q.WriteToAddrPort([]byte("hello"), netip.MustParseAddrPort("1.1.1.1:53"))
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("err = %v, want net.ErrClosed", err)
	}
	if tornDown.Load() != 0 {
		t.Fatalf("deferQuicConnFn called %d times on closed association, want 0", tornDown.Load())
	}
}

func TestWriteToAddrPortNativeFragmentationRespectsOverheadAndRetriesSmallerMTU(t *testing.T) {
	// maxUdpRelayPacketSize is 1452, but actual QUIC path MTU is 1000.
	// Sending a 2500B payload first attempts fragSize = 1452 - PacketOverHead,
	// hits DatagramTooLargeError(1000), and retries cleanly with fragSize = 1000 - PacketOverHead.
	qc := &mtuLimitingQuicConn{maxDatagram: 1000}
	q := &quicStreamPacketConn{
		quicConn:              qc,
		connId:                7,
		udpRelayMode:          common.NATIVE,
		maxUdpRelayPacketSize: 1452,
		incomingPackets:       NewPackets(4),
		readDeadline:          protocol.MakeDeadline(),
		writeDeadline:         protocol.MakeDeadline(),
	}
	payload := make([]byte, 2500)
	n, err := q.WriteToAddrPort(payload, netip.MustParseAddrPort("8.8.8.8:53"))
	if err != nil {
		t.Fatalf("WriteToAddrPort failed: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("written = %d, want %d", n, len(payload))
	}
	if len(qc.sent) < 3 {
		t.Fatalf("expected >= 3 fragments for 2500B at 1000B MTU, got %d", len(qc.sent))
	}
	for i, pkt := range qc.sent {
		if len(pkt) > 1000 {
			t.Fatalf("fragment %d len %d exceeds MTU 1000", i, len(pkt))
		}
	}
}
