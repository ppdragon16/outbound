//go:build linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 */

package obfs

import (
	"encoding/binary"
	"unsafe"

	"golang.org/x/sys/unix"
)

func cmsgAlignOf(salen int) int {
	const salign = int(unsafe.Sizeof(uintptr(0)))
	return (salen + salign - 1) &^ (salign - 1)
}

// findUDPSegmentOffset scans oob in a single zero-allocation pass, validates
// every control message header/length (matching unix.ParseSocketControlMessage),
// and returns the byte offset of the first UDP_SEGMENT uint16 payload.
func findUDPSegmentOffset(oob []byte) (dataOffset int, present bool, err error) {
	hdrAlign := unix.CmsgSpace(0)
	off := 0
	for off < len(oob) {
		rem := oob[off:]
		if len(rem) < unix.SizeofCmsghdr {
			return 0, false, errMalformedOOB
		}
		var h unix.Cmsghdr
		copy((*[unix.SizeofCmsghdr]byte)(unsafe.Pointer(&h))[:], rem[:unix.SizeofCmsghdr])
		if h.Len < unix.SizeofCmsghdr || uint64(h.Len) > uint64(len(rem)) {
			return 0, false, errMalformedOOB
		}
		dataLen := int(h.Len) - hdrAlign
		if dataLen < 0 {
			return 0, false, errMalformedOOB
		}
		if h.Level == unix.IPPROTO_UDP && h.Type == unix.UDP_SEGMENT {
			if dataLen < 2 {
				return 0, false, errMalformedOOB
			}
			if !present {
				dataOffset = off + hdrAlign
				present = true
			}
		}
		step := cmsgAlignOf(int(h.Len))
		if step <= 0 || step >= len(rem) {
			break
		}
		off += step
	}
	return dataOffset, present, nil
}

// udpSegmentInfo reports the segment size and byte offset of the UDP_SEGMENT
// control message payload in a single zero-allocation pass.
func udpSegmentInfo(oob []byte) (size, dataOffset int, present bool, err error) {
	if len(oob) == 0 {
		return 0, 0, false, nil
	}
	dataOffset, present, err = findUDPSegmentOffset(oob)
	if err != nil || !present {
		return 0, 0, false, err
	}
	return int(binary.NativeEndian.Uint16(oob[dataOffset : dataOffset+2])), dataOffset, true, nil
}

// udpSegmentSize reports the segment size of the UDP_SEGMENT control message
// of a UDP GSO request, which quic-go attaches to a batched write. present
// is false when the request carries no such message. Ancillary data the
// kernel's layout cannot account for is an error: taking it for "no
// segmentation" would send a batch of packets as one oversize datagram.
func udpSegmentSize(oob []byte) (size int, present bool, err error) {
	size, _, present, err = udpSegmentInfo(oob)
	return size, present, err
}

// setUDPSegmentSize rewrites the segment size of the UDP_SEGMENT control
// message in oob in place.
func setUDPSegmentSize(oob []byte, size uint16) error {
	dataOffset, present, err := findUDPSegmentOffset(oob)
	if err != nil || !present {
		return errMalformedOOB
	}
	binary.NativeEndian.PutUint16(oob[dataOffset:dataOffset+2], size)
	return nil
}
