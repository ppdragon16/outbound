// SPDX-License-Identifier: AGPL-3.0-only

package protocol

import (
	"sync/atomic"
	"time"
)

// HandshakeObserver receives the duration of establishing a new proxy session:
// the connect to the proxy server plus its TLS/QUIC handshake (and the
// protocol's own auth frame where the protocol sends one). addr is the proxy
// address the session was dialed to; the caller maps it back to its dialer
// record.
//
// It is a process-wide hook because the dialers live behind netproxy.Dialer,
// which has no reporting surface: the daemon installs one observer at startup.
type HandshakeObserver func(addr string, d time.Duration)

var handshakeObserver atomic.Pointer[HandshakeObserver]

// SetHandshakeObserver installs the observer (nil removes it).
func SetHandshakeObserver(fn HandshakeObserver) {
	if fn == nil {
		handshakeObserver.Store(nil)
		return
	}
	handshakeObserver.Store(&fn)
}

// ReportHandshake reports a newly established proxy session.
func ReportHandshake(addr string, d time.Duration) {
	if addr == "" || d <= 0 {
		return
	}
	if p := handshakeObserver.Load(); p != nil {
		(*p)(addr, d)
	}
}
