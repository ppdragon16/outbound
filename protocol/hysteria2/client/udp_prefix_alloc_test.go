package client

import (
	"bytes"
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/protocol/hysteria2/internal/protocol"
	"github.com/daeuniverse/quic-go"
)

type fakePrefixSendConn struct {
	quic.Connection

	entered chan struct{}
	release chan struct{}
	once    sync.Once

	maxLen int

	mu   sync.Mutex
	pkts [][]byte
}

func (f *fakePrefixSendConn) SendDatagramWithPrefix(prefix, p []byte) error {
	f.once.Do(func() {
		if f.entered != nil {
			close(f.entered)
		}
	})
	if f.release != nil {
		<-f.release
	}
	if f.maxLen > 0 && len(prefix)+len(p) > f.maxLen {
		return &quic.DatagramTooLargeError{MaxDataLen: int64(f.maxLen)}
	}
	if f.pkts != nil {
		cp := make([]byte, len(prefix)+len(p))
		copy(cp, prefix)
		copy(cp[len(prefix):], p)
		f.mu.Lock()
		f.pkts = append(f.pkts, cp)
		f.mu.Unlock()
	}
	return nil
}

func newPrefixTestSession(t *testing.T, conn *fakePrefixSendConn) *udpConn {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	sm := &udpSessionManager{conn: conn, ctx: ctx, cancel: cancel}
	u := &udpConn{
		ID:        7,
		ReceiveCh: make(chan []byte, 4),
		conn:      conn,
		sm:        sm,
		ctx:       ctx,
		cancel:    cancel,
	}
	sm.connMap.Store(uint32(7), u)
	return u
}

func TestUDPPrefixSendZeroAllocAndWireFormat(t *testing.T) {
	conn := &fakePrefixSendConn{pkts: make([][]byte, 0, 4)}
	u := newPrefixTestSession(t, conn)
	ap := netip.MustParseAddrPort("1.1.1.1:53")
	payload := bytes.Repeat([]byte("a"), 64)

	if _, err := u.WriteToAddrPort(payload, ap); err != nil {
		t.Fatalf("WriteToAddrPort: %v", err)
	}
	wantBuf := make([]byte, 256)
	wantN := (protocol.UDPMessage{
		SessionID: u.ID,
		PacketID:  0,
		FragID:    0,
		FragCount: 1,
		AddrPort:  ap,
		Data:      payload,
	}).Serialize(wantBuf)
	if len(conn.pkts) != 1 || !bytes.Equal(conn.pkts[0], wantBuf[:wantN]) {
		t.Fatalf("wire format mismatch: got %x, want %x", conn.pkts[0], wantBuf[:wantN])
	}

	// Zero-alloc check on steady-state non-fragmented prefix send.
	conn.pkts = nil
	allocs := testing.AllocsPerRun(100, func() {
		if _, err := u.WriteToAddrPort(payload, ap); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("WriteToAddrPort prefix path allocs = %v, want 0", allocs)
	}
}

func TestUDPPrefixSendFragmentedAndZeroAlloc(t *testing.T) {
	conn := &fakePrefixSendConn{maxLen: 64, pkts: make([][]byte, 0, 8)}
	u := newPrefixTestSession(t, conn)
	ap := netip.MustParseAddrPort("1.1.1.1:53")
	payload := bytes.Repeat([]byte{0x5a}, 120)

	if _, err := u.WriteToAddrPort(payload, ap); err != nil {
		t.Fatalf("fragmented WriteToAddrPort: %v", err)
	}
	if len(conn.pkts) < 2 {
		t.Fatalf("expected fragmented packets, got %d", len(conn.pkts))
	}
	var reassembled []byte
	var pktID uint16
	for i, raw := range conn.pkts {
		var m protocol.UDPMessage
		if err := protocol.ParseUDPMessage(raw, &m); err != nil {
			t.Fatalf("ParseUDPMessage[%d]: %v", i, err)
		}
		if i == 0 {
			pktID = m.PacketID
		} else if m.PacketID != pktID {
			t.Fatalf("fragment[%d] PacketID=%d, want %d", i, m.PacketID, pktID)
		}
		if m.FragID != uint8(i) || m.FragCount != uint8(len(conn.pkts)) {
			t.Fatalf("fragment[%d] FragID=%d FragCount=%d, want %d/%d", i, m.FragID, m.FragCount, i, len(conn.pkts))
		}
		reassembled = append(reassembled, m.Data...)
	}
	if !bytes.Equal(reassembled, payload) {
		t.Fatal("reassembled payload mismatch")
	}
}

func TestUDPPrefixCloseDoesNotBlockOnStalledSend(t *testing.T) {
	conn := &fakePrefixSendConn{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	u := newPrefixTestSession(t, conn)
	ap := netip.MustParseAddrPort("1.1.1.1:53")
	payload := make([]byte, 32)

	writeDone := make(chan error, 1)
	go func() {
		_, err := u.WriteToAddrPort(payload, ap)
		writeDone <- err
	}()
	<-conn.entered

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- u.Close()
	}()

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(time.Second):
		close(conn.release)
		t.Fatal("Close blocked on stalled SendDatagramWithPrefix (hdrMu must stay separate from writeMu)")
	}
	close(conn.release)
	if err := <-writeDone; err != nil {
		t.Fatalf("WriteToAddrPort after release: %v", err)
	}
}
