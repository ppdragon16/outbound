package protocol

import (
	"sync"

	utls "github.com/refraction-networking/utls"
)

// zeroRTTCacheCapacity is the number of resumable TLS sessions retained
// process-wide. One entry per (server name, ALPN) is enough for a handful of
// nodes; the LRU evicts the rest.
const zeroRTTCacheCapacity = 64

var (
	zeroRTTCacheOnce         sync.Once
	zeroRTTCache             utls.ClientSessionCache
	insecureZeroRTTCacheOnce sync.Once
	insecureZeroRTTCache     utls.ClientSessionCache
)

// ZeroRTTSessionCache returns the process-wide TLS session cache used by the
// protocols whose first request can travel in QUIC 0-RTT (masque/tuic).
func ZeroRTTSessionCache() utls.ClientSessionCache {
	zeroRTTCacheOnce.Do(func() {
		zeroRTTCache = utls.NewLRUClientSessionCache(zeroRTTCacheCapacity)
	})
	return zeroRTTCache
}

// InsecureZeroRTTSessionCache returns a separate cache for InsecureSkipVerify
// clients so unverified session tickets never leak into strict TLS verification.
func InsecureZeroRTTSessionCache() utls.ClientSessionCache {
	insecureZeroRTTCacheOnce.Do(func() {
		insecureZeroRTTCache = utls.NewLRUClientSessionCache(zeroRTTCacheCapacity)
	})
	return insecureZeroRTTCache
}

// queryValues is the subset of url.Values this package needs. Both net/url and
// the port-hopping fork used by the link parsers satisfy it, so the helper does
// not force either representation on its callers.
type queryValues interface {
	Get(string) string
}

// ZeroRTTRequested reports whether a link's query opts into 0-RTT. Accepted
// keys: zero_rtt, zero-rtt, zerortt, 0rtt, reduce_rtt, and zero_rtt_handshake
// (the sing-box spelling). 0-RTT data is replayable by an observer, so it
// stays opt-in per outbound rather than being switched on globally.
func ZeroRTTRequested(q queryValues) bool {
	for _, key := range []string{"zero_rtt", "zero-rtt", "zerortt", "0rtt", "reduce_rtt", "zero_rtt_handshake"} {
		if v := q.Get(key); v == "1" || v == "true" {
			return true
		}
	}
	return false
}
