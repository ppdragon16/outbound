//go:build linux

package obfs

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUDPSegmentInfoUnalignedOOBNoCheckptrPanic(t *testing.T) {
	// Build a valid UDP_SEGMENT control message on an aligned buffer, then copy
	// it to offset +1 so &oob[0] is intentionally misaligned under -race/checkptr.
	aligned := make([]byte, unix.CmsgSpace(2))
	cmsgLen := unix.CmsgLen(2)
	if unix.SizeofCmsghdr == 16 {
		binary.NativeEndian.PutUint64(aligned[0:8], uint64(cmsgLen))
		binary.NativeEndian.PutUint32(aligned[8:12], uint32(unix.IPPROTO_UDP))
		binary.NativeEndian.PutUint32(aligned[12:16], uint32(unix.UDP_SEGMENT))
	} else {
		binary.NativeEndian.PutUint32(aligned[0:4], uint32(cmsgLen))
		binary.NativeEndian.PutUint32(aligned[4:8], uint32(unix.IPPROTO_UDP))
		binary.NativeEndian.PutUint32(aligned[8:12], uint32(unix.UDP_SEGMENT))
	}
	binary.NativeEndian.PutUint16(aligned[unix.CmsgSpace(0):unix.CmsgSpace(0)+2], 1200)

	unalignedBacking := make([]byte, len(aligned)+1)
	oob := unalignedBacking[1:]
	copy(oob, aligned)

	segSize, off, present, err := udpSegmentInfo(oob)
	if err != nil {
		t.Fatalf("udpSegmentInfo(unaligned): %v", err)
	}
	if !present || segSize != 1200 || off != unix.CmsgSpace(0) {
		t.Fatalf("udpSegmentInfo = (%d, %d, %v), want (1200, %d, true)", segSize, off, present, unix.CmsgSpace(0))
	}
	if err := setUDPSegmentSize(oob, 1208); err != nil {
		t.Fatalf("setUDPSegmentSize(unaligned): %v", err)
	}
	segSize, _, _, err = udpSegmentInfo(oob)
	if err != nil || segSize != 1208 {
		t.Fatalf("after setUDPSegmentSize: (%d, %v), want (1208, nil)", segSize, err)
	}
}
