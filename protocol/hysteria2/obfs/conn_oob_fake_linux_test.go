//go:build linux

package obfs

import (
	"bytes"
	"errors"
	"math"
	"net"
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func ecnOOB(t *testing.T) []byte {
	t.Helper()
	oob := make([]byte, unix.CmsgSpace(1))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	h.Level = unix.IPPROTO_IP
	h.Type = unix.IP_TOS
	h.SetLen(unix.CmsgLen(1))
	oob[unix.CmsgSpace(0)] = 0x02 // ECT(0)
	return oob
}

func appendCmsgs(msgs ...[]byte) []byte {
	var out []byte
	for _, m := range msgs {
		out = append(out, m...)
	}
	return out
}

func segmentSize(t *testing.T, oob []byte) int {
	t.Helper()
	size, present, err := udpSegmentSize(oob)
	if err != nil || !present {
		t.Fatalf("UDP_SEGMENT control message: size %d, present %v, error %v; want one", size, present, err)
	}
	return size
}

// TestOOBWriteMsgUDPSinglePacketKeepsECN checks that an ECN control message on
// a single-packet write reaches the socket unchanged.
func TestOOBWriteMsgUDPSinglePacketKeepsECN(t *testing.T) {
	_, _, base := newFakeOOB()
	conn := wrapPacketConn(&fakeNetConn{base}, newTestObfuscator(t)).(*obfsPacketConnOOB)
	payload := []byte("a QUIC packet on the wire")
	oob := ecnOOB(t)

	n, oobn, err := conn.WriteMsgUDP(payload, oob, nil)
	if err != nil || n != len(payload) || oobn != len(oob) {
		t.Fatalf("WriteMsgUDP = %d, %d, %v; want %d, %d, nil", n, oobn, err, len(payload), len(oob))
	}
	w := base.writes[0]
	if !deobfuscatesAs(w.data, payload) {
		t.Fatalf("wire datagram is not a salamander encoding of the payload: %q", w.data)
	}
	if !bytes.Equal(w.oob, oob) {
		t.Fatalf("ECN control message changed on the way down: % x, want % x", w.oob, oob)
	}
}

// TestOOBWriteMsgUDPGSO covers a UDP GSO batch: every segment is obfuscated
// on its own, the segment size grows by the salt, other control messages
// survive, and the caller's control-message buffer is left untouched.
func TestOOBWriteMsgUDPGSO(t *testing.T) {
	_, _, base := newFakeOOB()
	conn := wrapPacketConn(&fakeNetConn{base}, newTestObfuscator(t)).(*obfsPacketConnOOB)
	seg := []byte("0123456789")
	batch := append(append([]byte{}, seg...), append(seg, []byte("tail")...)...)
	ecn, gso := ecnOOB(t), udpSegmentOOB(t, uint16(len(seg)))
	oob := appendCmsgs(ecn, gso)
	oobCopy := bytes.Clone(oob)
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 443}

	n, _, err := conn.WriteMsgUDP(batch, oob, addr)
	if err != nil || n != len(batch) {
		t.Fatalf("WriteMsgUDP = %d, %v; want %d, nil", n, err, len(batch))
	}
	if !bytes.Equal(oob, oobCopy) {
		t.Fatalf("caller's ancillary data was modified: % x, want % x", oob, oobCopy)
	}
	w := base.writes[0]
	if want := len(batch) + 3*smSaltLen; len(w.data) != want {
		t.Fatalf("wire batch is %d bytes, want %d", len(w.data), want)
	}
	if got, want := segmentSize(t, w.oob), len(seg)+smSaltLen; got != want {
		t.Fatalf("UDP_SEGMENT size = %d, want %d", got, want)
	}
	if !bytes.Equal(w.oob[:len(ecn)], ecn) {
		t.Fatalf("ECN control message did not survive: % x", w.oob[:len(ecn)])
	}
	wireSeg := len(seg) + smSaltLen
	for i, want := range [][]byte{seg, seg, []byte("tail")} {
		wire := w.data[i*wireSeg:]
		if !deobfuscatesAs(wire[:len(want)+smSaltLen], want) {
			t.Fatalf("segment %d is not a salamander encoding of %q: %q", i, want, wire[:len(want)+smSaltLen])
		}
	}
}

// TestOOBWriteMsgUDPGSOSingleSegment covers a UDP_SEGMENT control message on
// a payload that fits one segment: the datagram is obfuscated once and the
// segment size grows so the kernel still sees a single segment.
func TestOOBWriteMsgUDPGSOSingleSegment(t *testing.T) {
	_, _, base := newFakeOOB()
	conn := wrapPacketConn(&fakeNetConn{base}, newTestObfuscator(t)).(*obfsPacketConnOOB)
	payload := []byte("0123456789")
	oob := udpSegmentOOB(t, 64)

	if n, _, err := conn.WriteMsgUDP(payload, oob, nil); err != nil || n != len(payload) {
		t.Fatalf("WriteMsgUDP = %d, %v; want %d, nil", n, err, len(payload))
	}
	w := base.writes[0]
	if !deobfuscatesAs(w.data, payload) {
		t.Fatalf("wire datagram is not a salamander encoding of the payload: %q", w.data)
	}
	if got, want := segmentSize(t, w.oob), 64+smSaltLen; got != want {
		t.Fatalf("UDP_SEGMENT size = %d, want %d", got, want)
	}
}

// TestOOBWriteMsgUDPGSOErrorReachesCaller checks that a kernel GSO failure
// (EIO) is returned unchanged, since quic-go recognizes it to retry without
// GSO.
func TestOOBWriteMsgUDPGSOErrorReachesCaller(t *testing.T) {
	gsoErr := &os.SyscallError{Syscall: "sendmsg", Err: unix.EIO}
	_, _, base := newFakeOOB()
	base.err = gsoErr
	conn := wrapPacketConn(&fakeNetConn{base}, newTestObfuscator(t)).(*obfsPacketConnOOB)
	if _, _, err := conn.WriteMsgUDP([]byte("payload"), udpSegmentOOB(t, 4), nil); !errors.Is(err, gsoErr) {
		t.Fatalf("WriteMsgUDP error = %v, want the underlying %v", err, gsoErr)
	}
}

// TestOOBWriteMsgUDPRejectsUnusableSegmentSize covers the UDP_SEGMENT sizes
// the wrapper cannot reframe: zero (which it must reject rather than divide
// by) and one that overflows once the salt is added. Nothing reaches the
// socket in either case.
func TestOOBWriteMsgUDPRejectsUnusableSegmentSize(t *testing.T) {
	_, _, base := newFakeOOB()
	conn := wrapPacketConn(&fakeNetConn{base}, newTestObfuscator(t)).(*obfsPacketConnOOB)
	for _, size := range []uint16{0, math.MaxUint16 - smSaltLen + 1, math.MaxUint16} {
		if _, _, err := conn.WriteMsgUDP([]byte("payload"), udpSegmentOOB(t, size), nil); !errors.Is(err, errGSOSize) {
			t.Errorf("segment size %d: error = %v, want %v", size, err, errGSOSize)
		}
	}
	if len(base.writes) != 0 {
		t.Fatalf("underlying got %d writes, want 0", len(base.writes))
	}
}

// TestOOBWriteMsgUDPRejectsMalformedAncillaryData checks that ancillary data
// the kernel's control-message layout cannot account for is refused instead
// of being taken for "no segmentation", which would send a packet batch as one
// oversize datagram.
func TestOOBWriteMsgUDPRejectsMalformedAncillaryData(t *testing.T) {
	_, _, base := newFakeOOB()
	conn := wrapPacketConn(&fakeNetConn{base}, newTestObfuscator(t)).(*obfsPacketConnOOB)

	// A UDP_SEGMENT header whose data is cut short: one byte, then none.
	shortData := udpSegmentOOB(t, 10)
	hugeLen := udpSegmentOOB(t, 10)
	(*unix.Cmsghdr)(unsafe.Pointer(&hugeLen[0])).SetLen(1 << 40)
	cases := map[string][]byte{
		"length below the header size":   make([]byte, unix.CmsgSpace(0)),
		"length past the buffer":         hugeLen,
		"not a control message":          []byte("opaque ancillary data"),
		"UDP_SEGMENT with one data byte": shortData[:unix.CmsgSpace(0)+1],
		"UDP_SEGMENT without data":       shortData[:unix.CmsgSpace(0)],
	}
	for name, oob := range cases {
		if _, _, err := conn.WriteMsgUDP([]byte("payload"), oob, nil); !errors.Is(err, errMalformedOOB) {
			t.Errorf("%s: error = %v, want %v", name, err, errMalformedOOB)
		}
	}
	if len(base.writes) != 0 {
		t.Fatalf("underlying got %d writes, want 0", len(base.writes))
	}
}
