//go:build !linux

package smux

import (
	"errors"
	"net"
)

const BrutalAvailable = false

// SetBrutalOptions is unsupported outside Linux.
func SetBrutalOptions(conn net.Conn, sendBPS uint64) error {
	return errors.New("TCP Brutal is only supported on Linux")
}
