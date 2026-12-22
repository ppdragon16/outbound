package tuic

import (
	"errors"
	"io"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
)

func TestTuicPacketConnDeadlinesNonDestructiveAndRejectsDomainOrShortBuf(t *testing.T) {
	q := &quicStreamPacketConn{
		incomingPackets: NewPackets(8),
		readDeadline:    protocol.MakeDeadline(),
		writeDeadline:   protocol.MakeDeadline(),
	}
	defer func() {
		q.readDeadline.Set(time.Time{})
		q.writeDeadline.Set(time.Time{})
		_ = q.incomingPackets.Close()
	}()

	// 1. Read deadline returns os.ErrDeadlineExceeded without closing the association.
	if err := q.SetReadDeadline(time.Now().Add(15 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	var buf [8]byte
	_, _, err := q.ReadFromAddrPort(buf[:])
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ReadFromAddrPort after read deadline = %v, want os.ErrDeadlineExceeded", err)
	}
	if q.closed.Load() {
		t.Fatal("read deadline must not close the TUIC association")
	}
	_ = q.SetReadDeadline(time.Time{})

	// 2. Domain address with 3-byte name (+1B len = 4B) must NOT masquerade as IPv4.
	domPkt := getPacket()
	domPkt.FRAG_TOTAL = 1
	domPkt.ADDR = &Address{TYPE: AtypDomainName, ADDR: []byte{3, 'a', '.', 'b'}, PORT: 53}
	domPkt.DATA = pool.GetBuffer(3)
	copy(domPkt.DATA, "abc")
	domPkt.dataFromPool = true
	q.incomingPackets.PushBack(domPkt)

	_, _, err = q.ReadFromAddrPort(buf[:])
	var dropped *netproxy.ErrDatagramDropped
	if !errors.As(err, &dropped) {
		t.Fatalf("domain UDP source err = %v, want *netproxy.ErrDatagramDropped", err)
	}

	// 3. Oversized datagram returns DatagramDropped(io.ErrShortBuffer) instead of truncating.
	bigPkt := getPacket()
	bigPkt.FRAG_TOTAL = 1
	bigPkt.ADDR = &Address{TYPE: AtypIPv4, ADDR: []byte{1, 1, 1, 1}, PORT: 53}
	bigPkt.DATA = pool.GetBuffer(16)
	copy(bigPkt.DATA, "0123456789abcdef")
	bigPkt.dataFromPool = true
	q.incomingPackets.PushBack(bigPkt)

	_, _, err = q.ReadFromAddrPort(buf[:])
	if !errors.As(err, &dropped) || !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("short buffer err = %v, want DatagramDropped(io.ErrShortBuffer)", err)
	}

	// 4. Subsequent valid datagram still succeeds after timeout + drops.
	okPkt := getPacket()
	okPkt.FRAG_TOTAL = 1
	okPkt.ADDR = &Address{TYPE: AtypIPv4, ADDR: []byte{8, 8, 8, 8}, PORT: 53}
	okPkt.DATA = pool.GetBuffer(4)
	copy(okPkt.DATA, "pong")
	okPkt.dataFromPool = true
	q.incomingPackets.PushBack(okPkt)

	n, ap, err := q.ReadFromAddrPort(buf[:])
	if err != nil {
		t.Fatalf("subsequent valid ReadFromAddrPort: %v", err)
	}
	if string(buf[:n]) != "pong" || ap != netip.MustParseAddrPort("8.8.8.8:53") {
		t.Fatalf("got (%q, %v), want (\"pong\", 8.8.8.8:53)", string(buf[:n]), ap)
	}
}
