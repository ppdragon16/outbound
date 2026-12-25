package juicity

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/quic-go"
)

type pipeQuicStream struct {
	quic.Stream
	conn net.Conn
}

func (s *pipeQuicStream) Read(p []byte) (int, error)  { return s.conn.Read(p) }
func (s *pipeQuicStream) Write(p []byte) (int, error) { return s.conn.Write(p) }
func (s *pipeQuicStream) Close() error                { return s.conn.Close() }

type partialFailQuicStream struct {
	quic.Stream
	buf     bytes.Buffer
	failOn  int
	writes  int
	partial int
}

func (s *partialFailQuicStream) Write(p []byte) (int, error) {
	s.writes++
	if s.writes == s.failOn {
		n := min(s.partial, len(p))
		s.buf.Write(p[:n])
		return n, errors.New("injected partial write error")
	}
	return s.buf.Write(p)
}

func TestPacketConnReadFromDrainsPayloadOnDomainMapError(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	pc := &PacketConn{Conn: &Conn{Stream: &pipeQuicStream{conn: c1}, Metadata: &Metadata{Metadata: protocol.Metadata{IsClient: true}}, onceWrite: true}}

	go func() {
		badMeta := Metadata{
			Metadata: protocol.Metadata{
				Type:     protocol.MetadataTypeDomain,
				Hostname: "invalid..domain.invalid",
				Port:     53,
			},
			Network: "udp",
		}
		scratch1 := make([]byte, 256)
		frame1 := SealUDP(badMeta, scratch1, []byte("drop"))

		goodMeta := Metadata{
			Metadata: protocol.Metadata{
				Type:       protocol.MetadataTypeIPv4,
				CachedAddr: netip.MustParseAddr("1.2.3.4"),
				Port:       443,
			},
			Network: "udp",
		}
		scratch2 := make([]byte, 256)
		frame2 := SealUDP(goodMeta, scratch2, []byte("ok"))

		_, _ = c2.Write(append(append([]byte(nil), frame1...), frame2...))
	}()

	buf := make([]byte, 64)
	_, _, err := pc.ReadFromAddrPort(buf)
	var dropped *netproxy.ErrDatagramDropped
	if !errors.As(err, &dropped) {
		t.Fatalf("expected *netproxy.ErrDatagramDropped on domain mapping failure, got %v", err)
	}

	// Next packet must remain cleanly frame-aligned.
	n, ap, err := pc.ReadFromAddrPort(buf)
	if err != nil {
		t.Fatalf("second ReadFromAddrPort failed (framing desync): %v", err)
	}
	if string(buf[:n]) != "ok" || ap != netip.MustParseAddrPort("1.2.3.4:443") {
		t.Fatalf("got (%q, %v), want (\"ok\", 1.2.3.4:443)", buf[:n], ap)
	}
}

func TestPacketConnWriteLatchesWriteBrokenOnPartialWrite(t *testing.T) {
	fc := &partialFailQuicStream{failOn: 1, partial: 3}
	pc := &PacketConn{Conn: &Conn{Stream: fc, Metadata: &Metadata{}, onceWrite: true}}
	ap := netip.MustParseAddrPort("1.2.3.4:443")

	if _, err := pc.WriteToAddrPort([]byte("hello"), ap); err == nil {
		t.Fatal("expected first write to fail")
	}
	if _, err := pc.WriteToAddrPort([]byte("world"), ap); err == nil {
		t.Fatal("expected second write to fail after partial write latched writeBroken")
	}
	if fc.writes != 1 {
		t.Fatalf("expected second write to fail fast without touching underlay, writes=%d", fc.writes)
	}
}
