//go:build unix

package snell

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func unwrapSyscallConn(conn net.Conn) (syscall.Conn, bool) {
	var cur any = conn
	for range 32 {
		if cur == nil {
			return nil, false
		}
		if sc, ok := cur.(syscall.Conn); ok {
			return sc, true
		}
		if up, ok := cur.(interface{ Upstream() any }); ok {
			next := up.Upstream()
			if next == cur {
				return nil, false
			}
			cur = next
			continue
		}
		if nc, ok := cur.(interface{ NetConn() net.Conn }); ok {
			next := nc.NetConn()
			if next == cur {
				return nil, false
			}
			cur = next
			continue
		}
		return nil, false
	}
	return nil, false
}

// isIdleConnAlive probes an idle Snell TCP connection without consuming any
// bytes or blocking in Go's netpoller. A peer FIN or socket error always
// reports dead. Unexpected queued bytes report dead only on a raw TCP socket
// (wrapped transports such as ShadowTLS v3 or TLS may receive post-handshake
// control records like NewSessionTicket while idle).
func isIdleConnAlive(conn net.Conn) bool {
	sc, ok := unwrapSyscallConn(conn)
	if !ok {
		return true
	}
	if tc, isTCP := sc.(*net.TCPConn); isTCP && tc == nil {
		return false
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return false
	}
	_, isRawConn := conn.(syscall.Conn)
	alive := false
	cerr := raw.Control(func(fd uintptr) {
		var buf [1]byte
		for {
			n, _, rerr := unix.Recvfrom(int(fd), buf[:], unix.MSG_PEEK|unix.MSG_DONTWAIT)
			if rerr == unix.EINTR {
				continue
			}
			if n == 0 && rerr == nil {
				// Peer sent FIN.
				alive = false
				return
			}
			if n > 0 && rerr == nil {
				// Unexpected queued bytes on a raw idle Snell socket report dead;
				// wrapped transports (ShadowTLS/TLS) may hold legitimate control records.
				alive = !isRawConn
				return
			}
			alive = rerr == unix.EAGAIN || rerr == unix.EWOULDBLOCK
			return
		}
	})
	if cerr != nil {
		return false
	}
	return alive
}
