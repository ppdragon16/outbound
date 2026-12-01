package obfs

import (
	"bytes"
	"errors"
	"io"
	"net"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/daeuniverse/quic-go"
	"golang.org/x/net/ipv4"
)

// markerNetPacketConn is a net.PacketConn with no socket-configuration
// methods: the least capable conn the wrapper accepts.
type markerNetPacketConn struct {
	marker bool
}

func (c *markerNetPacketConn) ReadFrom(_ []byte) (int, net.Addr, error) {
	return 0, nil, io.EOF
}

func (c *markerNetPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return len(p), nil
}
func (c *markerNetPacketConn) Close() error                       { return nil }
func (c *markerNetPacketConn) LocalAddr() net.Addr                { return nil }
func (c *markerNetPacketConn) RemoteAddr() net.Addr               { return nil }
func (c *markerNetPacketConn) SetDeadline(_ time.Time) error      { return nil }
func (c *markerNetPacketConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *markerNetPacketConn) SetWriteDeadline(_ time.Time) error { return nil }

const testPSK = "cry_me_a_river"

func newTestObfuscator(t *testing.T) obfuscator {
	t.Helper()
	ob, err := newSalamanderObfuscator([]byte(testPSK))
	if err != nil {
		t.Fatal(err)
	}
	return ob
}

// obfuscatedBy returns the wire form of payload under a reference
// obfuscator, so tests never trust the implementation under test to produce
// its own expected bytes.
func obfuscatedBy(t *testing.T, payload []byte) []byte {
	t.Helper()
	ref := newTestObfuscator(t)
	wire := make([]byte, len(payload)+smSaltLen)
	if n := ref.Obfuscate(payload, wire); n != len(wire) {
		t.Fatalf("reference Obfuscate = %d, want %d", n, len(wire))
	}
	return wire
}

// deobfuscatesAs reports whether wire is a valid obfuscation of payload
// under the reference obfuscator.
func deobfuscatesAs(wire, payload []byte) bool {
	ref, err := newSalamanderObfuscator([]byte(testPSK))
	if err != nil {
		return false
	}
	plain := make([]byte, len(wire))
	n := ref.Deobfuscate(wire, plain)
	return n == len(payload) && bytes.Equal(plain[:n], payload)
}

// fakeOOBConn is an OOB-capable conn without being a net.Conn and without a
// batch reader: the least capable conn quic-go would still grant its OOB path.
// It records writes and serves scripted reads.
type fakeOOBConn struct {
	*markerNetPacketConn
	reads  [][]byte // wire datagrams served by ReadMsgUDP, in order
	writes []fakeWrite
	err    error // returned by every WriteMsgUDP
}

type fakeWrite struct {
	data, oob []byte
	addr      *net.UDPAddr
}

func (c *fakeOOBConn) SyscallConn() (syscall.RawConn, error) { return nil, errors.New("no fd") }
func (c *fakeOOBConn) SetReadBuffer(int) error               { return nil }
func (c *fakeOOBConn) SetWriteBuffer(int) error              { return nil }

func (c *fakeOOBConn) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error) {
	if len(c.reads) == 0 {
		return 0, 0, 0, nil, io.EOF
	}
	wire := c.reads[0]
	c.reads = c.reads[1:]
	return copy(b, wire), copy(oob, []byte("oob-data")), 0, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}, nil
}

func (c *fakeOOBConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	c.writes = append(c.writes, fakeWrite{bytes.Clone(b), bytes.Clone(oob), addr})
	return len(b), len(oob), c.err
}

// fakeNetConn adds the net.Conn methods, which lets the OOB wrapper read the
// conn through x/net's batch reader.
type fakeNetConn struct{ *fakeOOBConn }

func (c *fakeNetConn) Read([]byte) (int, error)    { return 0, io.EOF }
func (c *fakeNetConn) Write(b []byte) (int, error) { return len(b), nil }

var fakePeer = &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 443}

func (c *fakeNetConn) RemoteAddr() net.Addr { return fakePeer }

// fakeBatchConn supplies its own batch reader, as the UDP port-hopping conn
// does, and records the buffers it was handed.
type fakeBatchConn struct {
	*fakeOOBConn
	batches  [][]fakeDatagram
	seen     [][]byte
	batchErr error
}

type fakeDatagram struct {
	data, oob []byte
	addr      net.Addr
}

func (c *fakeBatchConn) ReadBatch(ms []ipv4.Message, _ int) (int, error) {
	if len(c.batches) == 0 {
		return 0, io.EOF
	}
	batch := c.batches[0]
	c.batches = c.batches[1:]
	c.seen = nil
	for i, dg := range batch {
		// The wrapper must have staged its own buffer here.
		c.seen = append(c.seen, ms[i].Buffers[0])
		ms[i].N = copy(ms[i].Buffers[0], dg.data)
		ms[i].NN = copy(ms[i].OOB, dg.oob)
		ms[i].Addr = dg.addr
	}
	return len(batch), c.batchErr
}

var (
	_ oobPacketConn = (*fakeOOBConn)(nil)
	_ oobPacketConn = (*fakeNetConn)(nil)
	_ batchConn     = (*fakeBatchConn)(nil)
)

// udpOnlyConn exposes the socket-configuration methods but neither ReadMsgUDP
// nor WriteMsgUDP.
type udpOnlyConn struct{ *fakeOOBConn }

// hostnameAddr is an address quic-go's OOB path cannot send to, as a host
// name the dialer resolves on each send: what dae's default FullCone dialer
// leaves as the conn's peer for a host-name server.
type hostnameAddr string

func (a hostnameAddr) Network() string { return "udp" }
func (a hostnameAddr) String() string  { return string(a) }

var fakeHostname = hostnameAddr("example.com:443")

// bareBatchConn has the OOB and batch methods but no RemoteAddr, as a conn
// implemented to the bare net.PacketConn interface has. The embedded
// interface is never called; only its method set matters here.
type bareBatchConn struct {
	net.PacketConn
	inner  *fakeOOBConn
	reader *fakeBatchConn
}

func (c *bareBatchConn) SyscallConn() (syscall.RawConn, error) { return c.inner.SyscallConn() }
func (c *bareBatchConn) SetReadBuffer(n int) error             { return c.inner.SetReadBuffer(n) }
func (c *bareBatchConn) SetWriteBuffer(n int) error            { return c.inner.SetWriteBuffer(n) }
func (c *bareBatchConn) ReadMsgUDP(b, oob []byte) (int, int, int, *net.UDPAddr, error) {
	return c.inner.ReadMsgUDP(b, oob)
}
func (c *bareBatchConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	return c.inner.WriteMsgUDP(b, oob, addr)
}
func (c *bareBatchConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	return c.reader.ReadBatch(ms, flags)
}

type fakeHostnameNetConn struct{ *fakeNetConn }
type fakeHostnameBatchConn struct{ *fakeBatchConn }

func (c *fakeHostnameNetConn) RemoteAddr() net.Addr   { return fakeHostname }
func (c *fakeHostnameBatchConn) RemoteAddr() net.Addr { return fakeHostname }

// newFakeOOB returns the three layers the tests build on.
func newFakeOOB() (*fakeBatchConn, *fakeNetConn, *fakeOOBConn) {
	base := &fakeOOBConn{markerNetPacketConn: &markerNetPacketConn{}}
	return &fakeBatchConn{fakeOOBConn: base}, &fakeNetConn{base}, base
}

// TestWrapPacketConnSelectsTierByCapability pins which wrapper each conn
// shape gets. Two hazards keep a conn off the OOB wrapper. An OOB-capable conn
// that cannot be given a batch reader must stay on the UDP-like wrapper,
// because quic-go grants its OOB path to any conn satisfying
// quic.OOBCapablePacketConn and would then read the raw socket behind the
// obfuscation. A conn whose peer is not a *net.UDPAddr must stay there too:
// quic-go's OOB path asserts that type on every send, from its send queue
// goroutine, and a host name would crash the process. Only the OOB wrapper
// exposes the peer address; the others leave the client its configured server
// address, as before.
func TestWrapPacketConnSelectsTierByCapability(t *testing.T) {
	ob := newTestObfuscator(t)
	batch, netConn, base := newFakeOOB()
	var _ oobPacketConn = (*bareBatchConn)(nil)
	cases := []struct {
		name      string
		conn      net.PacketConn
		want      any
		isOOB     bool
		hasRemote bool
		remote    net.Addr
	}{
		{"plain packet conn", &markerNetPacketConn{}, (*obfsPacketConn)(nil), false, false, nil},
		{"socket configuration only", &udpOnlyConn{base}, (*obfsPacketConnUDP)(nil), false, false, nil},
		{"OOB-capable, no batch reader, not a net.Conn", base, (*obfsPacketConnUDP)(nil), false, false, nil},
		{"OOB-capable net.Conn", netConn, (*obfsPacketConnOOB)(nil), true, true, fakePeer},
		{"OOB-capable with its own batch reader", batch, (*obfsPacketConnOOB)(nil), true, true, nil},
		{"OOB-capable net.Conn with a host-name peer", &fakeHostnameNetConn{netConn}, (*obfsPacketConnUDP)(nil), false, false, nil},
		{"batch reader with a host-name peer", &fakeHostnameBatchConn{batch}, (*obfsPacketConnUDP)(nil), false, false, nil},
		{"batch reader that reports no peer at all", &bareBatchConn{inner: base, reader: batch}, (*obfsPacketConnUDP)(nil), false, false, nil},
	}
	for _, tc := range cases {
		wrapped := wrapPacketConn(tc.conn, ob)
		if reflect.TypeOf(wrapped) != reflect.TypeOf(tc.want) {
			t.Errorf("%s: wrapper = %T, want %T", tc.name, wrapped, tc.want)
		}
		if _, isOOB := wrapped.(quic.OOBCapablePacketConn); isOOB != tc.isOOB {
			t.Errorf("%s: wrapper satisfies quic.OOBCapablePacketConn = %v, want %v", tc.name, isOOB, tc.isOOB)
		}
		remote, hasRemote := wrapped.(interface{ RemoteAddr() net.Addr })
		if hasRemote != tc.hasRemote {
			t.Errorf("%s: wrapper exposes RemoteAddr = %v, want %v", tc.name, hasRemote, tc.hasRemote)
		} else if hasRemote && remote.RemoteAddr() != tc.remote {
			t.Errorf("%s: RemoteAddr() = %v, want %v", tc.name, remote.RemoteAddr(), tc.remote)
		}
	}
}

// TestOOBWriteMsgUDPSinglePacket checks the non-GSO write without ancillary
// data: the wire bytes are a salamander encoding of the payload, the address
// is passed through, and n counts plaintext bytes. (Ancillary data is covered
// on Linux, where its kernel layout is defined.)
func TestOOBWriteMsgUDPSinglePacket(t *testing.T) {
	_, _, underlying := newFakeOOB()
	conn := wrapPacketConn(&fakeNetConn{underlying}, newTestObfuscator(t)).(*obfsPacketConnOOB)
	payload := []byte("a QUIC packet on the wire")
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 443}

	n, oobn, err := conn.WriteMsgUDP(payload, nil, addr)
	if err != nil || n != len(payload) || oobn != 0 {
		t.Fatalf("WriteMsgUDP = %d, %d, %v; want %d, 0, nil", n, oobn, err, len(payload))
	}
	if len(underlying.writes) != 1 {
		t.Fatalf("underlying got %d writes, want 1", len(underlying.writes))
	}
	w := underlying.writes[0]
	if !deobfuscatesAs(w.data, payload) {
		t.Fatalf("wire datagram is not a salamander encoding of the payload: %q", w.data)
	}
	if len(w.oob) != 0 {
		t.Fatalf("ancillary data appeared on the way down: % x", w.oob)
	}
	if w.addr != addr {
		t.Fatalf("address changed on the way down: %v, want %v", w.addr, addr)
	}
}

// TestOOBWriteMsgUDPPropagatesError checks that the underlying write error,
// which quic-go inspects to fall back from GSO, reaches it unchanged.
func TestOOBWriteMsgUDPPropagatesError(t *testing.T) {
	writeErr := errors.New("sendmsg: EIO")
	_, _, base := newFakeOOB()
	base.err = writeErr
	conn := wrapPacketConn(&fakeNetConn{base}, newTestObfuscator(t)).(*obfsPacketConnOOB)
	if _, _, err := conn.WriteMsgUDP([]byte("payload"), nil, nil); !errors.Is(err, writeErr) {
		t.Fatalf("WriteMsgUDP error = %v, want the underlying %v", err, writeErr)
	}
}

// TestOOBReadBatchOwnReader covers the delegation form: the wrapped conn
// supplies the batch reader (as the UDP port-hopping conn does). Datagrams are
// read into the wrapper's buffers and deobfuscated into the caller's, while
// ancillary data and addresses are passed through untouched.
func TestOOBReadBatchOwnReader(t *testing.T) {
	first, second := []byte("first packet"), []byte("second packet, a bit longer")
	oobData := []byte("ecn-and-pktinfo")
	batches, _, _ := newFakeOOB()
	sender := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
	batches.batches = [][]fakeDatagram{{
		{obfuscatedBy(t, first), oobData, sender},
		{[]byte("short"), oobData, sender},
		{obfuscatedBy(t, second), oobData, sender},
	}}
	conn := wrapPacketConn(batches, newTestObfuscator(t)).(*obfsPacketConnOOB)

	ms, plain := make([]ipv4.Message, 4), make([][]byte, 4)
	for i := range ms {
		plain[i] = bytes.Repeat([]byte{0xFF}, 1452)
		ms[i].Buffers = [][]byte{plain[i]}
		ms[i].OOB = make([]byte, 128)
	}
	n, err := conn.ReadBatch(ms, 0)
	if err != nil || n != 3 {
		t.Fatalf("ReadBatch = %d, %v; want 3, nil", n, err)
	}
	want := [][]byte{first, nil, second}
	for i := 0; i < n; i++ {
		if &ms[i].Buffers[0][0] != &plain[i][0] {
			t.Errorf("message %d: caller buffer was not handed back", i)
		}
		if ms[i].NN != len(oobData) || !bytes.Equal(ms[i].OOB[:ms[i].NN], oobData) {
			t.Errorf("message %d: ancillary data = % x (NN %d), want % x", i, ms[i].OOB[:ms[i].NN], ms[i].NN, oobData)
		}
		if ms[i].Addr != sender {
			t.Errorf("message %d: Addr = %v, want %v", i, ms[i].Addr, sender)
		}
		if want[i] == nil {
			if ms[i].N != 0 {
				t.Errorf("message %d: N = %d, want 0 for a datagram shorter than a salt", i, ms[i].N)
			}
			continue
		}
		if !bytes.Equal(plain[i][:ms[i].N], want[i]) {
			t.Errorf("message %d: plaintext = %q, want %q", i, plain[i][:ms[i].N], want[i])
		}
		if &batches.seen[i][0] == &plain[i][0] || cap(batches.seen[i]) < udpBufferSize {
			t.Errorf("message %d: the underlying read into a caller buffer instead of a wire-sized private one", i)
		}
	}
}

// TestOOBReadMsgUDPSkipsInvalidDatagrams checks the single-datagram read of
// the OOB interface: valid datagrams come back deobfuscated with their
// ancillary data, invalid ones are skipped.
func TestOOBReadMsgUDPSkipsInvalidDatagrams(t *testing.T) {
	payload := []byte("a datagram that deobfuscates")
	_, _, base := newFakeOOB()
	base.reads = [][]byte{[]byte("short"), obfuscatedBy(t, payload)}
	conn := wrapPacketConn(&fakeNetConn{base}, newTestObfuscator(t)).(*obfsPacketConnOOB)

	buf, oob := make([]byte, 128), make([]byte, 16)
	n, oobn, _, addr, err := conn.ReadMsgUDP(buf, oob)
	if err != nil || n != len(payload) || !bytes.Equal(buf[:n], payload) {
		t.Fatalf("ReadMsgUDP = %d, %v, %q; want %d, nil, %q", n, err, buf[:max(n, 0)], len(payload), payload)
	}
	if oobn != len("oob-data") || string(oob[:oobn]) != "oob-data" || addr == nil || addr.Port != 443 {
		t.Fatalf("ReadMsgUDP ancillary data = %q, addr = %v; want the underlying's", oob[:oobn], addr)
	}
}
