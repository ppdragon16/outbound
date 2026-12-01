//go:build linux

package obfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

func udpSegmentOOB(t *testing.T, size uint16) []byte {
	t.Helper()
	oob := make([]byte, unix.CmsgSpace(2))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	h.Level = unix.IPPROTO_UDP
	h.Type = unix.UDP_SEGMENT
	h.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(oob[unix.CmsgSpace(0):], size)
	return oob
}

// TestOOBRealSocket exercises the OOB wrapper over real loopback sockets of
// both address families: ReadBatch against wire datagrams produced by the
// reference obfuscator, and WriteMsgUDP in both the single-packet and the
// UDP GSO form.
//
// The peer's reader is parked before each write and the batch read is
// repeated until every datagram has arrived: a datagram reaching a socket
// nobody is reading yet, or a batch that is still being queued, must not
// decide the outcome.
func TestOOBRealSocket(t *testing.T) {
	for _, loop := range []struct{ network, addr string }{
		{"udp", "127.0.0.1"},
		{"udp6", "::1"},
	} {
		t.Run(loop.network, func(t *testing.T) {
			ip := net.ParseIP(loop.addr)
			if ip == nil {
				t.Fatalf("bad loopback address %q", loop.addr)
			}
			wrapped, err := net.ListenUDP(loop.network, &net.UDPAddr{IP: ip})
			if err != nil {
				if loop.network == "udp6" {
					t.Skipf("no IPv6 loopback: %v", err)
				}
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = wrapped.Close() })
			peer, err := net.ListenUDP(loop.network, &net.UDPAddr{IP: ip})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = peer.Close() })
			deadline := time.Now().Add(5 * time.Second)
			if err := peer.SetReadDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if err := wrapped.SetReadDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			peerAddr, ok := peer.LocalAddr().(*net.UDPAddr)
			if !ok {
				t.Fatalf("peer address is %T", peer.LocalAddr())
			}

			conn, err := WrapPacketConnSalamander(wrapped, []byte(testPSK))
			if err != nil {
				t.Fatal(err)
			}
			oob, ok := conn.(*obfsPacketConnOOB)
			if !ok {
				t.Fatalf("a *net.UDPConn must get the OOB wrapper, got %T", conn)
			}

			// --- receive: valid, garbage, too short, and a wire-sized packet ---
			payloads := [][]byte{
				[]byte("first packet"),
				bytes.Repeat([]byte{0xAB}, 1452), // 1460 bytes on the wire: one byte over quic-go's 1452-byte packet buffer
				[]byte("third packet"),
			}
			for _, p := range payloads {
				if _, err := peer.WriteToUDP(obfuscatedBy(t, p), wrapped.LocalAddr().(*net.UDPAddr)); err != nil {
					t.Fatal(err)
				}
			}
			// Junk first (40 bytes), then a datagram shorter than a salt.
			for _, junk := range [][]byte{bytes.Repeat([]byte{0x5A}, 40), []byte("short")} {
				if _, err := peer.WriteToUDP(junk, wrapped.LocalAddr().(*net.UDPAddr)); err != nil {
					t.Fatal(err)
				}
			}

			const sent = 5 // three payloads and two invalid datagrams, all queued before the read
			var got [][]byte
			for len(got) < sent {
				ms := make([]ipv4.Message, 8)
				plain := make([][]byte, len(ms))
				for i := range ms {
					plain[i] = make([]byte, 1452)
					ms[i].Buffers = [][]byte{plain[i]}
					ms[i].OOB = make([]byte, 128)
				}
				n, err := oob.ReadBatch(ms, 0)
				if err != nil {
					t.Fatalf("ReadBatch with %d of %d datagrams in: %v", len(got), sent, err)
				}
				for i := range ms {
					if &ms[i].Buffers[0][0] != &plain[i][0] {
						t.Fatalf("message %d: caller buffer was not handed back", i)
					}
				}
				for i := range ms[:n] {
					if ms[i].Addr == nil || ms[i].Addr.String() != peerAddr.String() {
						t.Fatalf("message %d: Addr = %v, want the sender %v", i, ms[i].Addr, peerAddr)
					}
					got = append(got, bytes.Clone(plain[i][:ms[i].N]))
				}
			}
			if len(got) != sent {
				t.Fatalf("received %d datagrams, want %d; got lengths %v", len(got), sent, lensOf(got))
			}
			// Datagrams keep their order, so the batch is the one that was sent.
			for i, p := range payloads {
				if !bytes.Equal(got[i], p) {
					t.Fatalf("datagram %d = %q (%d bytes), want %q (%d bytes)", i, got[i][:min(16, len(got[i]))], len(got[i]), p[:min(16, len(p))], len(p))
				}
			}
			// Salamander has no integrity check: the 40-byte junk comes through as
			// 32 bytes of garbage for the QUIC layer to discard, while only the
			// datagram too short to carry a salt is dropped here.
			if len(got[3]) != 32 || len(got[4]) != 0 {
				t.Fatalf("unexpected handling of the invalid datagrams; got lengths %v", lensOf(got))
			}

			// parkPeer reads want datagrams at the peer from now on, as a real
			// peer's read loop would, and hands them back once all arrived or
			// the deadline passes. It returns a channel that is closed once
			// the reader is about to block in its first read, so the writer
			// does not race the reader to the socket.
			parkPeer := func(want int) (<-chan struct{}, <-chan [][]byte) {
				parked, out := make(chan struct{}), make(chan [][]byte, 1)
				go func() {
					var got [][]byte
					buf := make([]byte, 2048)
					close(parked)
					for len(got) < want {
						k, _, _, _, err := peer.ReadMsgUDP(buf, nil)
						if err != nil {
							break
						}
						got = append(got, bytes.Clone(buf[:k]))
					}
					out <- got
				}()
				return parked, out
			}

			// --- send: single packet ---
			parked, single := parkPeer(1)
			<-parked
			if n, _, err := oob.WriteMsgUDP([]byte("hello peer"), nil, peerAddr); err != nil || n != len("hello peer") {
				t.Fatalf("WriteMsgUDP = %d, %v, want %d, nil", n, err, len("hello peer"))
			}
			if got := <-single; len(got) != 1 || !deobfuscatesAs(got[0], []byte("hello peer")) {
				t.Fatalf("peer received %d datagrams; the first is not a salamander encoding of the payload", len(got))
			}

			// --- send: UDP GSO batch of three segments ---
			seg := []byte("0123456789") // segment size 10: two full segments, one shorter
			batch := append(append([]byte{}, seg...), append(seg, []byte("tail")...)...)
			parked, segments := parkPeer(3)
			<-parked
			if _, _, err := oob.WriteMsgUDP(batch, udpSegmentOOB(t, 10), peerAddr); err != nil {
				if isGSOUnsupported(err) {
					t.Skipf("loopback does not support UDP GSO: %v", err)
				}
				t.Fatalf("WriteMsgUDP (GSO): %v", err)
			}
			gotSegments := <-segments
			if len(gotSegments) != 3 {
				t.Fatalf("GSO batch arrived as %d datagrams, want 3", len(gotSegments))
			}
			for i, want := range [][]byte{seg, seg, []byte("tail")} {
				if !deobfuscatesAs(gotSegments[i], want) {
					t.Fatalf("segment %d is not a salamander encoding of %q: %q", i, want, gotSegments[i])
				}
			}
		})
	}
}

func lensOf(ds [][]byte) []int {
	out := make([]int, len(ds))
	for i, d := range ds {
		out[i] = len(d)
	}
	return out
}

func isGSOUnsupported(err error) bool {
	var se *os.SyscallError
	return errors.As(err, &se) && (se.Err == unix.EIO || se.Err == unix.EINVAL || se.Err == unix.ENOPROTOOPT || se.Err == unix.EOPNOTSUPP)
}
