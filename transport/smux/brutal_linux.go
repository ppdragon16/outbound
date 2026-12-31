//go:build linux

package smux

import (
	"fmt"
	"net"
	"os"
	"reflect"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	BrutalAvailable = true
	tcpBrutalParams = 23301
)

type tcpBrutalParamsStruct struct {
	Rate     uint64
	CwndGain uint32
}

// SetBrutalOptions configures Linux TCP Brutal congestion control on the
// underlying TCP socket reached by unwrapping conn.
func SetBrutalOptions(conn net.Conn, sendBPS uint64) error {
	sc, ok := unwrapSyscallConn(conn)
	if !ok {
		return fmt.Errorf("brutal: cannot unwrap %s to syscall.Conn", reflect.TypeOf(conn))
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	ctrlErr := raw.Control(func(fd uintptr) {
		if err := unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, "brutal"); err != nil {
			sockErr = fmt.Errorf("setsockopt IPPROTO_TCP TCP_CONGESTION brutal: %w (ensure tcp-brutal kernel module is loaded)", err)
			return
		}
		params := tcpBrutalParamsStruct{
			Rate:     sendBPS,
			CwndGain: 20, // hysteria2 default
		}
		_, _, errno := unix.Syscall6(
			unix.SYS_SETSOCKOPT,
			fd,
			unix.IPPROTO_TCP,
			tcpBrutalParams,
			uintptr(unsafe.Pointer(&params)),
			unsafe.Sizeof(params),
			0,
		)
		runtime.KeepAlive(&params)
		if errno != 0 {
			sockErr = os.NewSyscallError("setsockopt IPPROTO_TCP TCP_BRUTAL_PARAMS", errno)
		}
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return sockErr
}
