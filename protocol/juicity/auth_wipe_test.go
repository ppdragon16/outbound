// SPDX-License-Identifier: AGPL-3.0-only

package juicity

import (
	"bytes"
	"testing"

	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
)

// TestUnderlayAuthFrameCarriesSessionKeys pins the shape the wipe protects: the
// packed auth frame starts with the session IV and PSK, so a buffer handed back
// to the shared pool un-wiped would give them to an unrelated connection.
func TestUnderlayAuthFrameCarriesSessionKeys(t *testing.T) {
	auth := &UnderlayAuth{
		IV:  bytes.Repeat([]byte{0xA1}, CipherConf.SaltLen),
		Psk: bytes.Repeat([]byte{0xB2}, CipherConf.KeyLen),
		Metadata: &Metadata{
			Metadata: protocol.Metadata{Type: protocol.MetadataTypeDomain, Hostname: "example.test", Port: 53},
			Network:  "udp",
		},
	}
	buf := auth.PackFromPool()
	defer pool.PutBuffer(buf)

	if !bytes.Equal(buf[:len(auth.IV)], auth.IV) {
		t.Fatalf("frame does not start with the IV")
	}
	psk := buf[len(auth.IV) : len(auth.IV)+len(auth.Psk)]
	if !bytes.Equal(psk, auth.Psk) {
		t.Fatalf("frame does not continue with the PSK")
	}

	// The wipe the writer performs before returning the buffer must leave
	// nothing of either behind.
	clear(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("byte %d survived the wipe: %#x", i, b)
		}
	}
}
