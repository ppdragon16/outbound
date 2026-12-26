package dialer

import (
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/daeuniverse/outbound/common/bandwidth"
)

var allowInsecureKeys = [...]string{"allowInsecure", "allow_insecure", "allowinsecure", "skipVerify", "insecure"}

// ParseAllowInsecure reports whether any standard TLS-verification-skip query
// alias is truthy in q.
func ParseAllowInsecure(q url.Values) bool {
	for _, k := range allowInsecureKeys {
		if b, _ := strconv.ParseBool(q.Get(k)); b {
			return true
		}
	}
	return false
}

// QuicV2Requested reports whether a link asks for QUIC v2 (RFC 9369) in the
// first packet via ?quic_version=2 (or the quic-version / quicv2=1 aliases).
func QuicV2Requested(q url.Values) bool {
	v := q.Get("quic_version")
	if v == "" {
		v = q.Get("quic-version")
	}
	return v == "2" || v == "v2" || q.Get("quicv2") == "1"
}

// ParseRTT parses an optional positive ?rtt= duration parameter.
func ParseRTT(q url.Values) (time.Duration, error) {
	v := q.Get("rtt")
	if v == "" {
		return 0, nil
	}
	rtt, err := time.ParseDuration(v)
	if err != nil || rtt <= 0 {
		return 0, InvalidParameterErr
	}
	return rtt, nil
}

// ResolveQuicRx resolves the effective QUIC receive bandwidth (bytes/s) and
// RTT assumption, letting per-link values override global ExtraOption defaults.
func ResolveQuicRx(linkRx uint64, linkRTT time.Duration, opt *ExtraOption) (uint64, time.Duration, error) {
	rx := linkRx
	if rx == 0 && opt != nil && opt.BandwidthMaxRx != "" {
		v, err := bandwidth.Parse(opt.BandwidthMaxRx)
		if err != nil {
			return 0, 0, fmt.Errorf("invalid bandwidth value for MaxRx: %w", err)
		}
		rx = v
	}
	rtt := linkRTT
	if rtt == 0 && opt != nil {
		rtt = opt.BandwidthRTT
	}
	return rx, rtt, nil
}
