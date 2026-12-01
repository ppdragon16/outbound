//go:build linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 */

package obfs

import (
	"encoding/binary"

	"golang.org/x/sys/unix"
)

// udpSegmentSize reports the segment size of the UDP_SEGMENT control message
// of a UDP GSO request, which quic-go attaches to a batched write. present
// is false when the request carries no such message. Ancillary data the
// kernel's layout cannot account for is an error: taking it for "no
// segmentation" would send a batch of packets as one oversize datagram.
func udpSegmentSize(oob []byte) (size int, present bool, err error) {
	if len(oob) == 0 {
		return 0, false, nil
	}
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return 0, false, errMalformedOOB
	}
	for _, msg := range msgs {
		if isUDPSegmentMessage(msg) {
			if len(msg.Data) < 2 {
				return 0, false, errMalformedOOB
			}
			return int(binary.NativeEndian.Uint16(msg.Data)), true, nil
		}
	}
	return 0, false, nil
}

// setUDPSegmentSize rewrites the segment size of the UDP_SEGMENT control
// message in oob in place.
func setUDPSegmentSize(oob []byte, size uint16) error {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return errMalformedOOB
	}
	for _, msg := range msgs {
		if isUDPSegmentMessage(msg) {
			if len(msg.Data) < 2 {
				return errMalformedOOB
			}
			binary.NativeEndian.PutUint16(msg.Data, size)
			return nil
		}
	}
	return errMalformedOOB
}

func isUDPSegmentMessage(msg unix.SocketControlMessage) bool {
	return msg.Header.Level == unix.IPPROTO_UDP && msg.Header.Type == unix.UDP_SEGMENT
}
