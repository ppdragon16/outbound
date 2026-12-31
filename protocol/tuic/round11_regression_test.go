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

func TestDeferQuicConnTearsDownOnQuicConnectionErrors(t *testing.T) {
	// All quic-go connection termination errors unwrap to net.ErrClosed;
	// deferQuicConn must still trigger forceClose so dead clients are evicted
	// from clientRing and their underlying sockets/readers are torn down.
	cases := []struct {
		name string
		err  error
	}{
		{"IdleTimeoutError", &quic.IdleTimeoutError{}},
		{"ApplicationError", &quic.ApplicationError{ErrorCode: 1, ErrorMessage: "peer closed"}},
		{"TransportError", &quic.TransportError{ErrorCode: quic.NoError}},
		{"StatelessResetError", &quic.StatelessResetError{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !errors.Is(tc.err, net.ErrClosed) {
				t.Fatalf("precondition failed: %T does not unwrap to net.ErrClosed", tc.err)
			}
			closedCh := make(chan struct{}, 1)
			c := &clientImpl{
				onClose: func() {
					closedCh <- struct{}{}
				},
			}
			c.deferQuicConn(nil, tc.err)
			if !c.closed.Load() {
				t.Fatalf("deferQuicConn(%T) did not mark client closed", tc.err)
			}
			select {
			case <-closedCh:
			case <-time.After(time.Second):
				t.Fatalf("deferQuicConn(%T) did not invoke onClose", tc.err)
			}
		})
	}

	// Non-fatal per-operation errors must NOT tear down the client.
	c := &clientImpl{}
	c.deferQuicConn(nil, os.ErrDeadlineExceeded)
	c.deferQuicConn(nil, &quic.DatagramTooLargeError{MaxDataLen: 1200})
	if c.closed.Load() {
		t.Fatal("non-fatal per-operation error tore down shared TUIC client")
	}
}

type errQuicConn struct {
	quic.Connection
	sendErr    error
	openUniErr error
	closeCalls atomic.Int32
}

func (c *errQuicConn) SendDatagram([]byte) error {
	return c.sendErr
}

func (c *errQuicConn) OpenUniStream() (quic.SendStream, error) {
	return nil, c.openUniErr
}

func (c *errQuicConn) CloseWithError(quic.ApplicationErrorCode, string) error {
	c.closeCalls.Add(1)
	return nil
}

func TestWriteToAddrPortClientDeferQuicConnFallback(t *testing.T) {
	dst := netip.MustParseAddrPort("1.1.1.1:53")

	t.Run("local deadline and closed association do not close client", func(t *testing.T) {
		c := &clientImpl{}
		q := &quicStreamPacketConn{
			client:                c,
			quicConn:              &errQuicConn{sendErr: &quic.IdleTimeoutError{}},
			udpRelayMode:          common.NATIVE,
			maxUdpRelayPacketSize: 1200,
			incomingPackets:       NewPackets(4),
			readDeadline:          protocol.MakeDeadline(),
			writeDeadline:         protocol.MakeDeadline(),
		}
		defer q.writeDeadline.Set(time.Time{})

		_ = q.SetWriteDeadline(time.Now().Add(-time.Second))
		if _, err := q.WriteToAddrPort([]byte("hello"), dst); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("err = %v, want os.ErrDeadlineExceeded", err)
		}
		if c.closed.Load() {
			t.Fatal("local write deadline closed shared TUIC client")
		}

		_ = q.SetWriteDeadline(time.Time{})
		q.closed.Store(true)
		if _, err := q.WriteToAddrPort([]byte("hello"), dst); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("err = %v, want net.ErrClosed", err)
		}
		if c.closed.Load() {
			t.Fatal("closed association closed shared TUIC client")
		}
	})

	t.Run("native SendDatagram error tears down client", func(t *testing.T) {
		closedCh := make(chan struct{}, 1)
		c := &clientImpl{onClose: func() { closedCh <- struct{}{} }}
		q := &quicStreamPacketConn{
			client:                c,
			quicConn:              &errQuicConn{sendErr: &quic.IdleTimeoutError{}},
			udpRelayMode:          common.NATIVE,
			maxUdpRelayPacketSize: 1200,
			incomingPackets:       NewPackets(4),
			readDeadline:          protocol.MakeDeadline(),
			writeDeadline:         protocol.MakeDeadline(),
		}
		if _, err := q.WriteToAddrPort([]byte("hello"), dst); err == nil {
			t.Fatal("expected SendDatagram error")
		}
		if !c.closed.Load() {
			t.Fatal("expected client.closed to be true after IdleTimeoutError")
		}
		select {
		case <-closedCh:
		case <-time.After(time.Second):
			t.Fatal("expected onClose to be invoked")
		}
	})

	t.Run("quic OpenUniStream error tears down client", func(t *testing.T) {
		closedCh := make(chan struct{}, 1)
		c := &clientImpl{onClose: func() { closedCh <- struct{}{} }}
		q := &quicStreamPacketConn{
			client:                c,
			quicConn:              &errQuicConn{openUniErr: &quic.ApplicationError{ErrorCode: 1, ErrorMessage: "peer closed"}},
			udpRelayMode:          common.QUIC,
			maxUdpRelayPacketSize: 1200,
			incomingPackets:       NewPackets(4),
			readDeadline:          protocol.MakeDeadline(),
			writeDeadline:         protocol.MakeDeadline(),
		}
		if _, err := q.WriteToAddrPort([]byte("hello"), dst); err == nil {
			t.Fatal("expected OpenUniStream error")
		}
		if !c.closed.Load() {
			t.Fatal("expected client.closed to be true after ApplicationError")
		}
		select {
		case <-closedCh:
		case <-time.After(time.Second):
			t.Fatal("expected onClose to be invoked")
		}
	})
}
