package tuic

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/daeuniverse/outbound/protocol/tuic/common"
	"github.com/daeuniverse/quic-go"
)

type stubPrefixQuicConn struct {
	stubQuicConn
	pkts   [][]byte
	maxLen int
}

func (s *stubPrefixQuicConn) SendDatagramWithPrefix(prefix, p []byte) error {
	if s.maxLen > 0 && len(prefix)+len(p) > s.maxLen {
		return &quic.DatagramTooLargeError{MaxDataLen: int64(s.maxLen)}
	}
	if s.pkts != nil {
		cp := make([]byte, len(prefix)+len(p))
		copy(cp, prefix)
		copy(cp[len(prefix):], p)
		s.pkts = append(s.pkts, cp)
	}
	return nil
}

func TestTUICNativePrefixSendZeroAllocAndWireFormat(t *testing.T) {
	conn := &stubPrefixQuicConn{pkts: make([][]byte, 0, 4)}
	q := &quicStreamPacketConn{
		quicConn:              conn,
		connId:                42,
		udpRelayMode:          common.NATIVE,
		maxUdpRelayPacketSize: 1200,
	}
	ap := netip.MustParseAddrPort("1.1.1.1:53")
	payload := bytes.Repeat([]byte("z"), 64)

	if _, err := q.WriteToAddrPort(payload, ap); err != nil {
		t.Fatalf("WriteToAddrPort: %v", err)
	}
	if len(conn.pkts) != 1 {
		t.Fatalf("got %d packets, want 1", len(conn.pkts))
	}
	pkt, err := readPacketFromMessageZeroCopy(conn.pkts[0], nil)
	if err != nil {
		t.Fatalf("ParsePacketFromBytes: %v", err)
	}
	defer pkt.Release()
	if pkt.ASSOC_ID != 42 || pkt.FRAG_TOTAL != 1 || pkt.FRAG_ID != 0 || !bytes.Equal(pkt.DATA, payload) {
		t.Fatalf("decoded packet mismatch: assoc=%d frag=%d/%d len=%d", pkt.ASSOC_ID, pkt.FRAG_ID, pkt.FRAG_TOTAL, len(pkt.DATA))
	}

	// Non-fragmented steady-state prefix send must not allocate.
	conn.pkts = nil
	allocs := testing.AllocsPerRun(100, func() {
		if _, err := q.WriteToAddrPort(payload, ap); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("TUIC native WriteToAddrPort allocs = %v, want 0", allocs)
	}
}

func TestTUICNativePrefixFragmentedZeroAlloc(t *testing.T) {
	conn := &stubPrefixQuicConn{pkts: make([][]byte, 0, 8)}
	q := &quicStreamPacketConn{
		quicConn:              conn,
		connId:                7,
		udpRelayMode:          common.NATIVE,
		maxUdpRelayPacketSize: 64,
	}
	ap := netip.MustParseAddrPort("1.1.1.1:53")
	payload := bytes.Repeat([]byte{0x3c}, 120)

	if _, err := q.WriteToAddrPort(payload, ap); err != nil {
		t.Fatalf("fragmented WriteToAddrPort: %v", err)
	}
	if len(conn.pkts) < 2 {
		t.Fatalf("expected fragmented packets, got %d", len(conn.pkts))
	}
	var reassembled []byte
	for i, raw := range conn.pkts {
		pkt, err := readPacketFromMessageZeroCopy(raw, nil)
		if err != nil {
			t.Fatalf("ParsePacketFromBytes[%d]: %v", i, err)
		}
		if pkt.FRAG_ID != uint8(i) || pkt.FRAG_TOTAL != uint8(len(conn.pkts)) {
			pkt.Release()
			t.Fatalf("fragment[%d] header mismatch: %d/%d", i, pkt.FRAG_ID, pkt.FRAG_TOTAL)
		}
		reassembled = append(reassembled, pkt.DATA...)
		pkt.Release()
	}
	if !bytes.Equal(reassembled, payload) {
		t.Fatal("reassembled payload mismatch")
	}

	// Fragmented prefix send must not allocate either.
	conn.pkts = nil
	allocs := testing.AllocsPerRun(50, func() {
		if _, err := q.WriteToAddrPort(payload, ap); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("TUIC native fragmented WriteToAddrPort allocs = %v, want 0", allocs)
	}
}
