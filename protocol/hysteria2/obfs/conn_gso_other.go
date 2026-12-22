//go:build !linux

/*
 * SPDX-License-Identifier: AGPL-3.0-only
 */

package obfs

// udpSegmentSize reports no UDP GSO request: UDP_SEGMENT is a Linux control
// message, so a batched request never reaches this build and WriteMsgUDP
// obfuscates its payload as one datagram.
func udpSegmentInfo([]byte) (size, dataOffset int, present bool, err error) {
	return 0, 0, false, nil
}

func udpSegmentSize([]byte) (size int, present bool, err error) {
	return 0, false, nil
}

func setUDPSegmentSize([]byte, uint16) error { return nil }
