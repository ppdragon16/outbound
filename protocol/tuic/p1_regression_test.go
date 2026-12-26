package tuic

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/protocol/tuic/common"
	"github.com/daeuniverse/quic-go"
)

type stubQuicConn struct {
	quic.Connection
	msgs      [][]byte
	idx       int
	sendErr   error
	closedErr error
	mu        sync.Mutex
}

func (s *stubQuicConn) SendDatagram([]byte) error { return s.sendErr }
func (s *stubQuicConn) OpenUniStream() (quic.SendStream, error) {
	return nil, errors.New("not supported")
}
func (s *stubQuicConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.idx >= len(s.msgs) {
		return nil, context.Canceled
	}
	m := s.msgs[s.idx]
	s.idx++
	return m, nil
}
func (s *stubQuicConn) ReleaseDatagram([]byte) {}
func (s *stubQuicConn) CloseWithError(quic.ApplicationErrorCode, string) error {
	return nil
}

func TestSetDeadlineZeroDoesNotClosePacketConn(t *testing.T) {
	pkts := NewPackets(4)
	q := &quicStreamPacketConn{
		quicConn:              &stubQuicConn{},
		incomingPackets:       pkts,
		udpRelayMode:          common.NATIVE,
		maxUdpRelayPacketSize: 1200,
	}
	defer q.Close()

	if err := q.SetDeadline(time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("SetDeadline(future): %v", err)
	}
	// Clearing the deadline with time.Time{} must NOT close the UDP association.
	if err := q.SetDeadline(time.Time{}); err != nil {
		t.Fatalf("SetDeadline(zero): %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	if q.closed.Load() {
		t.Fatal("SetDeadline(time.Time{}) closed the active UDP session")
	}
}

func TestFragWriteNativeNegativeOrTinyFragSizeNoPanic(t *testing.T) {
	sc := &stubQuicConn{}
	ap := netip.MustParseAddrPort("1.1.1.1:53")
	payload := make([]byte, 300)

	var tooLarge *quic.DatagramTooLargeError
	if err := fragWriteNative(sc, 1, 1, ap, payload, -10); !errors.As(err, &tooLarge) {
		t.Fatalf("fragSize=-10 err = %v, want *quic.DatagramTooLargeError", err)
	}
	if err := fragWriteNative(sc, 1, 1, ap, payload, 0); !errors.As(err, &tooLarge) {
		t.Fatalf("fragSize=0 err = %v, want *quic.DatagramTooLargeError", err)
	}
	if err := fragWriteNative(sc, 1, 1, ap, payload, 1); !errors.As(err, &tooLarge) {
		t.Fatalf("fragSize=1 (>255 frags) err = %v, want *quic.DatagramTooLargeError", err)
	}
}

func TestBuildAndWritePacketBufUnmapsIPv4(t *testing.T) {
	mapped := netip.MustParseAddrPort("[::ffff:1.2.3.4]:53")
	b1 := buildPacketBuf(1, 2, 1, 0, []byte("hi"), mapped)
	if b1[10] != AtypIPv4 {
		t.Fatalf("buildPacketBuf ATYP = %d, want AtypIPv4 (%d)", b1[10], AtypIPv4)
	}
	scratch := make([]byte, 64)
	b2 := writePacketBufInto(scratch, 1, 2, 1, 0, []byte("hi"), mapped)
	if b2[10] != AtypIPv4 {
		t.Fatalf("writePacketBufInto ATYP = %d, want AtypIPv4 (%d)", b2[10], AtypIPv4)
	}
}

func TestHandleMessageIgnoresMalformedUDPDatagram(t *testing.T) {
	ap := netip.MustParseAddrPort("8.8.8.8:53")
	validMsg := buildPacketBuf(7, 1, 1, 0, []byte("ok"), ap)
	// Truncated PacketType datagram (version=5, type=PacketType, missing rest)
	malformed := []byte{Ver5, byte(PacketType), 0x00, 0x07}

	sc := &stubQuicConn{msgs: [][]byte{malformed, validMsg}}
	pkts := NewPackets(4)
	defer pkts.Close()

	c := &clientImpl{
		ClientOption: &ClientOption{UdpRelayMode: common.NATIVE},
		udp:          true,
	}
	c.udpIncomingPacketsMap.Store(uint16(7), pkts)

	// handleMessage must skip malformed and still deliver validMsg before EOF.
	_ = c.handleMessage(sc)

	pkt, closed := pkts.PopFrontBlock()
	if closed || pkt == nil {
		t.Fatal("valid datagram after malformed datagram was not delivered")
	}
	if string(pkt.DATA) != "ok" {
		t.Fatalf("delivered payload = %q, want %q", pkt.DATA, "ok")
	}
	pkt.Release()
}

func TestPacketConnWriteScratchCloseRaceNoLeak(t *testing.T) {
	ap := netip.MustParseAddrPort("1.1.1.1:53")
	for i := 0; i < 32; i++ {
		q := &quicStreamPacketConn{
			quicConn:              &stubQuicConn{},
			incomingPackets:       NewPackets(4),
			udpRelayMode:          common.NATIVE,
			maxUdpRelayPacketSize: 1200,
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if _, err := q.WriteToAddrPort([]byte("pkt"), ap); err != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			_ = q.Close()
		}()
		wg.Wait()

		q.writeMu.Lock()
		leaked := q.writeScratch != nil
		q.writeMu.Unlock()
		if leaked {
			t.Fatalf("iter %d: writeScratch was allocated after Close and leaked", i)
		}
	}
}

func TestSetDeadlineExpiryDoesNotDeadlockClose(t *testing.T) {
	q := &quicStreamPacketConn{
		quicConn:              &stubQuicConn{},
		incomingPackets:       NewPackets(4),
		udpRelayMode:          common.NATIVE,
		maxUdpRelayPacketSize: 1200,
	}
	if err := q.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}

	// Wait until the deadline timer has fired (non-destructively) and verify
	// Close completes promptly without any timer/lock deadlock.
	select {
	case <-q.readDeadline.Wait():
	case <-time.After(2 * time.Second):
		t.Fatal("read deadline did not expire")
	}
	if q.closed.Load() {
		t.Fatal("deadline expiry must not close the packet conn")
	}

	done := make(chan struct{})
	go func() {
		_ = q.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close blocked after deadline expiry (timer callback lock-order deadlock)")
	}
}
