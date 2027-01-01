//go:build !linux && !android

package netproxy

import (
	"fmt"
	"syscall"
)

// BindToDeviceControl is unsupported outside Linux/Android.
var BindToDeviceControl = func(_ syscall.RawConn, iface string) error {
	if iface == "" {
		return nil
	}
	return fmt.Errorf("bind_interface %q is not supported on this operating system", iface)
}
