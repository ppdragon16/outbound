//go:build linux || android

package netproxy

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

// BindToDeviceControl binds a socket to iface via SO_BINDTODEVICE before
// connect/bind. Replaced in tests when verifying control hook invocation.
var BindToDeviceControl = func(c syscall.RawConn, iface string) error {
	if iface == "" {
		return nil
	}
	var sockOptErr error
	controlErr := c.Control(func(fd uintptr) {
		if err := unix.BindToDevice(int(fd), iface); err != nil {
			sockOptErr = fmt.Errorf("error setting SO_BINDTODEVICE(%s): %w", iface, err)
		}
	})
	if controlErr != nil {
		return fmt.Errorf("error invoking socket control function: %w", controlErr)
	}
	return sockOptErr
}
