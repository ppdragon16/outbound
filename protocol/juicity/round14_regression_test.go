package juicity

import (
	"errors"
	"testing"

	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/quic-go"
)

type partialWriteStream struct {
	quic.Stream
	writes    [][]byte
	failAfter int // bytes to accept before returning errFail
	errFail   error
}

func (s *partialWriteStream) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	s.writes = append(s.writes, cp)
	if s.errFail != nil {
		n := min(len(p), s.failAfter)
		return n, s.errFail
	}
	return len(p), nil
}

func TestConnCoalescesHeaderAndLatchesPartialHeaderWrite(t *testing.T) {
	baseMeta, err := protocol.ParseMetadata("1.1.1.1:443")
	if err != nil {
		t.Fatal(err)
	}
	baseMeta.IsClient = true
	meta := &Metadata{
		Metadata: baseMeta,
		Network:  "tcp",
	}

	// Normal write coalesces header + payload in one Stream.Write call.
	okStream := &partialWriteStream{}
	c := &Conn{Stream: okStream, Metadata: meta}
	n, err := c.Write([]byte("hello"))
	if err != nil || n != 5 {
		t.Fatalf("Write = (%d, %v), want (5, nil)", n, err)
	}
	if len(okStream.writes) != 1 {
		t.Fatalf("expected 1 coalesced Write call, got %d", len(okStream.writes))
	}

	// Partial header write must latch writeBroken so a second Write cannot re-emit header.
	boom := errors.New("stream reset")
	badStream := &partialWriteStream{failAfter: 2, errFail: boom}
	c2 := &Conn{Stream: badStream, Metadata: meta}
	if _, err := c2.Write([]byte("hello")); !errors.Is(err, boom) {
		t.Fatalf("first Write err = %v, want %v", err, boom)
	}
	badStream.errFail = nil
	if _, err := c2.Write([]byte("again")); !errors.Is(err, boom) {
		t.Fatalf("second Write after partial header err = %v, want latched %v", err, boom)
	}
	if len(badStream.writes) != 1 {
		t.Fatalf("underlying Stream.Write called %d times, want 1 (latched)", len(badStream.writes))
	}
}
