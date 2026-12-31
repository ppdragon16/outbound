package dialer

import (
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/outbound/common/bandwidth"
	"github.com/daeuniverse/outbound/common/ech"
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

// SplitCSV splits raw on commas, trims whitespace, and drops empty tokens.
func SplitCSV(raw string) []string {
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

// ParseALPN parses a comma-separated "alpn" query parameter, trimming whitespace
// and dropping empty tokens.
func ParseALPN(q url.Values) []string {
	return SplitCSV(q.Get("alpn"))
}

// ShadowTLSOptions holds ShadowTLS query parameters shared across URI dialers.
type ShadowTLSOptions struct {
	Version string
	Pass    string
	SNI     string
	Strict  bool
}

// ParseShadowTLS parses stls / stlspass / stlsni / stlsstrict query parameters.
func ParseShadowTLS(q url.Values) ShadowTLSOptions {
	return ShadowTLSOptions{
		Version: q.Get("stls"),
		Pass:    q.Get("stlspass"),
		SNI:     q.Get("stlsni"),
		Strict:  ParseBoolQuery(q, "stlsstrict", "stls_strict"),
	}
}

// ExportShadowTLS writes non-empty ShadowTLS options to q. When opts.SNI equals
// primarySNI, stlsni is omitted to keep exported links concise.
func ExportShadowTLS(q *url.Values, opts ShadowTLSOptions, primarySNI string) {
	if opts.Version == "" {
		return
	}
	q.Set("stls", opts.Version)
	if opts.Pass != "" {
		q.Set("stlspass", opts.Pass)
	}
	if opts.SNI != "" && opts.SNI != primarySNI {
		q.Set("stlsni", opts.SNI)
	}
	if opts.Strict {
		q.Set("stlsstrict", "1")
	}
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

// ParseECH extracts ECH parameters from URL query values. Supported keys:
//   - ech: "1"/"true" (DNS HTTPS RR), "<domain>+<dns>" (Xray form), or base64/PEM ECHConfigList
//   - ech_config / ech-config / echConfig: static base64 or PEM ECHConfigList
//   - ech_query_server_name / ech-query-server-name / ech_domain: HTTPS RR query domain override
//   - ech_dns / ech-dns: DoH (https://...) or DNS (host:port) server override
func ParseECH(q url.Values) (ech.Options, error) {
	opts, err := ech.ParseQueryValue(q.Get("ech"))
	if err != nil {
		return ech.Options{}, fmt.Errorf("%w: %v", InvalidParameterErr, err)
	}
	if cfg := FirstNonEmptyQuery(q, "ech_config", "ech-config", "echConfig"); cfg != "" {
		if _, err := ech.DecodeConfigList(cfg); err != nil {
			return ech.Options{}, fmt.Errorf("%w: %v", InvalidParameterErr, err)
		}
		opts.Enabled = true
		opts.Config = cfg
	}
	if qsn := FirstNonEmptyQuery(q, "ech_query_server_name", "ech-query-server-name", "ech_domain"); qsn != "" {
		opts.Enabled = true
		opts.QueryServerName = qsn
	}
	if dnsAddr := FirstNonEmptyQuery(q, "ech_dns", "ech-dns"); dnsAddr != "" {
		if err := ech.ValidateDNS(dnsAddr); err != nil {
			return ech.Options{}, fmt.Errorf("%w: %v", InvalidParameterErr, err)
		}
		opts.DNS = dnsAddr
	}
	return opts, nil
}

// ResolveECH merges per-link ECH options with global ExtraOption defaults
// (global ECHDNS fills in when the link enabled ECH without a per-link DNS).
func ResolveECH(opts ech.Options, opt *ExtraOption) ech.Options {
	if !opts.IsEnabled() {
		return ech.Options{}
	}
	if opts.DNS == "" && opt != nil && opt.ECHDNS != "" {
		opts.DNS = opt.ECHDNS
	}
	return opts
}

// ExportECH writes non-empty ECH options into query values for ExportToURL.
func ExportECH(q *url.Values, opts ech.Options) {
	if !opts.IsEnabled() {
		return
	}
	if opts.Config != "" {
		q.Set("ech_config", opts.Config)
	} else {
		q.Set("ech", "1")
	}
	if opts.QueryServerName != "" {
		q.Set("ech_query_server_name", opts.QueryServerName)
	}
	if opts.DNS != "" {
		q.Set("ech_dns", opts.DNS)
	}
}
