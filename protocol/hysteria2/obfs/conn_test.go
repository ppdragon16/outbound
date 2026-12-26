package obfs

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// addrPortInner adds the quic-go fast path onto a real UDP socket, mirroring
// how udpHopPacketConn exposes ReadFromAddrPort.
type addrPortInner struct {
	*net.UDPConn
}

func (c *addrPortInner) ReadFromAddrPort(p []byte) (int, netip.AddrPort, error) {
	return c.UDPConn.ReadFromUDPAddrPort(p)
}

func (c *addrPortInner) WriteToAddrPort(p []byte, ap netip.AddrPort) (int, error) {
	return c.UDPConn.WriteToUDPAddrPort(p, ap)
}

// The wrapper must satisfy the full AddrPort-flavored PacketConn shape.
var _ interface {
	ReadFromAddrPort([]byte) (int, netip.AddrPort, error)
	WriteToAddrPort([]byte, netip.AddrPort) (int, error)
} = (*obfsPacketConnUDP)(nil)

// TestObfsReadFromAddrPort verifies that the wrapper both forwards the fast
// path and deobfuscates the payload, and that the peer address survives.
func TestObfsReadFromAddrPort(t *testing.T) {
	peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peerAddr := peer.LocalAddr().(*net.UDPAddr)

	inner0, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	inner := &addrPortInner{UDPConn: inner0}

	ob, err := newSalamanderObfuscator([]byte("test-psk"))
	if err != nil {
		t.Fatal(err)
	}
	// A UDP-like inner now takes the OOB tier (it can be given a batch reader
	// and its peer is addressable); both tiers expose the AddrPort fast path.
	wrapped := wrapPacketConn(inner, ob)
	opc, ok := wrapped.(interface {
		ReadFromAddrPort([]byte) (int, netip.AddrPort, error)
		WriteToAddrPort([]byte, netip.AddrPort) (int, error)
		Close() error
		SetReadDeadline(time.Time) error
	})
	if !ok {
		t.Fatalf("udp-like inner must expose the AddrPort fast path, got %T", wrapped)
	}
	defer opc.Close()

	// Craft one obfuscated wire packet and deliver it to the inner socket.
	wire := make([]byte, 128)
	payload := []byte("deobfuscated-payload")
	wireLen := ob.Obfuscate(payload, wire)
	if wireLen != len(payload)+smSaltLen {
		t.Fatalf("Obfuscate = %d", wireLen)
	}
	if _, err := peer.WriteToUDP(wire[:wireLen], inner0.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, udpBufferSize)
	opc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, ap, err := opc.ReadFromAddrPort(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != string(payload) {
		t.Fatalf("payload = %q, want %q", buf[:n], payload)
	}
	if ap != peerAddr.AddrPort() {
		t.Fatalf("addr = %v, want %v", ap, peerAddr.AddrPort())
	}

	// WriteToAddrPort forwards through the obfuscation layer: the peer must
	// receive an obfuscated wire packet that deobfuscates to the payload.
	peer.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := opc.WriteToAddrPort(payload, peerAddr.AddrPort()); err != nil {
		t.Fatal(err)
	}
	wbuf := make([]byte, udpBufferSize)
	rn, _, err := peer.ReadFromUDP(wbuf)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, udpBufferSize)
	if n := ob.Deobfuscate(wbuf[:rn], out); n != len(payload) || string(out[:n]) != string(payload) {
		t.Fatalf("peer payload = %q, want %q", out[:n], payload)
	}
}

// hopOnlyPacketConn is a net.PacketConn that can hop ports, so the wrapper's
// forwarding can be observed through the interface the client holds. Only
// HopNow is exercised; the embedded (nil) PacketConn supplies the rest of the
// shape.
type hopOnlyPacketConn struct {
	net.PacketConn
	hops int
}

func (h *hopOnlyPacketConn) HopNow() bool {
	h.hops++
	return true
}

// TestWrapPacketConnForwardsHop pins the obfs passthrough: the hysteria2 client
// only keeps the obfuscated packet conn, so a wrapper that swallowed HopNow
// would silently disable the on-demand port hop for every obfuscated link.
// Obfuscation is also used for single-port addresses, whose conn has no hop
// capability at all - the wrapper must report that honestly instead of
// claiming a hop happened.
func TestWrapPacketConnForwardsHop(t *testing.T) {
	base := &hopOnlyPacketConn{}
	wrapped, err := WrapPacketConnSalamander(base, []byte("test-psk"))
	if err != nil {
		t.Fatal(err)
	}
	hopper, ok := wrapped.(interface{ HopNow() bool })
	if !ok {
		t.Fatal("the obfuscated conn must expose HopNow")
	}
	if !hopper.HopNow() {
		t.Fatal("HopNow must report the wrapped conn can hop")
	}
	if base.hops != 1 {
		t.Fatalf("wrapped conn saw %d hops, want 1", base.hops)
	}

	// A plain conn (single-port address) has nothing to hop: report false
	// rather than pretending the port changed.
	wrappedPlain, err := WrapPacketConnSalamander(&noHopPacketConn{}, []byte("test-psk"))
	if err != nil {
		t.Fatal(err)
	}
	if hopper, ok := wrappedPlain.(interface{ HopNow() bool }); !ok {
		t.Fatal("the obfuscated conn must expose HopNow")
	} else if hopper.HopNow() {
		t.Fatal("a single-port conn must not report a hop")
	}
}

// noHopPacketConn has no HopNow method at all.
type noHopPacketConn struct {
	net.PacketConn
}

type hopLikeNonSyscallConn struct {
	net.PacketConn
	readBufSet  int
	writeBufSet int
}

func (c *hopLikeNonSyscallConn) ReadFromAddrPort(p []byte) (int, netip.AddrPort, error) {
	return c.PacketConn.(*net.UDPConn).ReadFromUDPAddrPort(p)
}
func (c *hopLikeNonSyscallConn) WriteToAddrPort(p []byte, ap netip.AddrPort) (int, error) {
	return c.PacketConn.(*net.UDPConn).WriteToUDPAddrPort(p, ap)
}
func (c *hopLikeNonSyscallConn) SetReadBuffer(n int) error  { c.readBufSet = n; return nil }
func (c *hopLikeNonSyscallConn) SetWriteBuffer(n int) error { c.writeBufSet = n; return nil }

func TestWrapPacketConnNonSyscallKeepsAddrPortAndBufferSizing(t *testing.T) {
	peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	inner0, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer inner0.Close()

	inner := &hopLikeNonSyscallConn{PacketConn: inner0}
	wrapped, err := WrapPacketConnSalamander(inner, []byte("test-psk"))
	if err != nil {
		t.Fatal(err)
	}
	opc, ok := wrapped.(interface {
		ReadFromAddrPort([]byte) (int, netip.AddrPort, error)
		WriteToAddrPort([]byte, netip.AddrPort) (int, error)
		SetReadBuffer(int) error
		SetWriteBuffer(int) error
	})
	if !ok {
		t.Fatalf("non-SyscallConn wrapper %T lost AddrPort/buffer sizing", wrapped)
	}
	_ = opc.SetReadBuffer(1 << 20)
	_ = opc.SetWriteBuffer(2 << 20)
	if inner.readBufSet != 1<<20 || inner.writeBufSet != 2<<20 {
		t.Fatalf("buffer sizing not forwarded: read=%d write=%d", inner.readBufSet, inner.writeBufSet)
	}
	payload := []byte("hop-salamander")
	if _, err := opc.WriteToAddrPort(payload, peer.LocalAddr().(*net.UDPAddr).AddrPort()); err != nil {
		t.Fatal(err)
	}
}
