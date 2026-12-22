package tuic

import (
	"net/netip"
	"testing"

	"github.com/daeuniverse/outbound/pool"
)

func newTestPacket(id, fragTotal, fragID uint8, data string) *Packet {
	p := getPacket()
	p.PKT_ID = 1
	p.FRAG_TOTAL = fragTotal
	p.FRAG_ID = fragID
	p.ADDR = &Address{TYPE: socks5AddressTypeIPv4, ADDR: []byte{127, 0, 0, 1}, PORT: 9}
	p.DATA = pool.GetBuffer(len(data))
	copy(p.DATA, data)
	p.dataFromPool = true
	return p
}

// A duplicate FRAG_ID must be released instead of silently dropped; an
// inconsistent FRAG_TOTAL must not index past the reassembly slice.
func TestDeFraggerReleasesDuplicateAndInconsistentFragments(t *testing.T) {
	d := getDeFragger()
	defer putDeFragger(d)
	var buf [16]byte

	first := newTestPacket(1, 2, 0, "ab")
	if _, _, assembled, err := d.Feed(first, buf[:]); assembled || err != nil {
		t.Fatalf("single fragment assembled early: assembled=%v err=%v", assembled, err)
	}

	duplicate := newTestPacket(1, 2, 0, "cd")
	if _, _, assembled, err := d.Feed(duplicate, buf[:]); assembled || err != nil {
		t.Fatalf("duplicate fragment assembled: assembled=%v err=%v", assembled, err)
	}
	if !duplicate.released {
		t.Fatalf("duplicate fragment was not released")
	}
	if len(d.frags) != 2 || d.frags[0] != first {
		t.Fatalf("duplicate fragment replaced the stored one")
	}

	// Same PKT_ID, different FRAG_TOTAL: release instead of growing the slice.
	inconsistent := newTestPacket(1, 5, 4, "ef")
	if _, _, assembled, err := d.Feed(inconsistent, buf[:]); assembled || err != nil {
		t.Fatalf("inconsistent fragment assembled: assembled=%v err=%v", assembled, err)
	}
	if !inconsistent.released {
		t.Fatalf("inconsistent fragment was not released")
	}

	last := newTestPacket(1, 2, 1, "gh")
	n, ap, assembled, err := d.Feed(last, buf[:])
	if !assembled || err != nil {
		t.Fatalf("fragments did not assemble: assembled=%v err=%v", assembled, err)
	}
	if got, want := string(buf[:n]), "abgh"; got != want {
		t.Fatalf("assembled payload = %q, want %q", got, want)
	}
	if ap != (netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 9)) {
		t.Fatalf("assembled addr = %v", ap)
	}
}

const socks5AddressTypeIPv4 = 1
