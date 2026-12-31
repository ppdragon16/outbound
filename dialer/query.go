package dialer

import (
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/outbound/common/bandwidth"
)

var allowInsecureKeys = [...]string{"allowInsecure", "allow_insecure", "allowinsecure", "skipVerify", "insecure"}

// ParseBoolQuery reports whether any query alias in keys parses truthy.
func ParseBoolQuery(q url.Values, keys ...string) bool {
	for _, k := range keys {
		if b, _ := strconv.ParseBool(q.Get(k)); b {
			return true
		}
	}
	return false
}

// ParseAllowInsecure reports whether any standard TLS-verification-skip query
// alias is truthy in q.
func ParseAllowInsecure(q url.Values) bool {
	return ParseBoolQuery(q, allowInsecureKeys[:]...)
}

// ParseCWND parses the "cwnd" query parameter. Invalid or negative values
// degrade to 0 so malformed links fall back to the default congestion controller.
func ParseCWND(q url.Values) int {
	cwnd, err := strconv.Atoi(q.Get("cwnd"))
	if err != nil || cwnd < 0 {
		return 0
	}
	return cwnd
}

// ParseALPN parses a comma-separated "alpn" query parameter, trimming whitespace
// and dropping empty tokens.
func ParseALPN(q url.Values) []string {
	raw := q.Get("alpn")
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// FirstNonEmptyQuery returns the first non-empty query parameter value among keys.
func FirstNonEmptyQuery(q url.Values, keys ...string) string {
	for _, k := range keys {
		if v := q.Get(k); v != "" {
			return v
		}
	}
	return ""
}

// ParseEarlyDataParams parses WebSocket early data query parameters (?ed= and
// ?eh= / ?early-data-header-name= / ?early_data_header_name=). Non-positive or
// invalid ed values degrade to 0.
func ParseEarlyDataParams(q url.Values) (maxED int, headerName string) {
	if edStr := q.Get("ed"); edStr != "" {
		if n, err := strconv.Atoi(edStr); err == nil && n > 0 {
			maxED = n
		}
	}
	headerName = FirstNonEmptyQuery(q, "eh", "early-data-header-name", "early_data_header_name")
	return maxED, headerName
}

// ParseDurationSeconds parses the first non-empty query parameter in keys as
// either a Go duration (e.g. "30s") or an integer number of seconds (e.g. "30").
func ParseDurationSeconds(q url.Values, keys ...string) (time.Duration, error) {
	v := FirstNonEmptyQuery(q, keys...)
	if v == "" {
		return 0, nil
	}
	if d, err := time.ParseDuration(v); err == nil {
		if d <= 0 {
			return 0, InvalidParameterErr
		}
		return d, nil
	}
	secs, err := strconv.Atoi(v)
	if err != nil || secs <= 0 || int64(secs) > math.MaxInt64/int64(time.Second) {
		return 0, InvalidParameterErr
	}
	return time.Duration(secs) * time.Second, nil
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
