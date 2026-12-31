package dialer

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/daeuniverse/outbound/common/bandwidth"
)

// SmuxOptions holds sing-mux configuration shared across URI dialers and
// standalone smux:// / h2mux:// / yamux:// hops.
type SmuxOptions struct {
	Enabled     bool   `json:"enabled,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	Padding     bool   `json:"padding,omitempty"`
	Concurrency int    `json:"concurrency,omitempty"`
	IdleTimeout int    `json:"idle_timeout,omitempty"`
	MinSpare    int    `json:"min_spare,omitempty"`
	MaxDialing  int    `json:"max_dialing,omitempty"`
	Brutal      bool   `json:"brutal,omitempty"`
	BrutalUp    string `json:"brutal_up,omitempty"`
	BrutalDown  string `json:"brutal_down,omitempty"`
}

// ParseSmuxProtocol validates and normalizes a sing-mux protocol name.
// Empty string normalizes to "".
func ParseSmuxProtocol(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "", nil
	case "smux":
		return "smux", nil
	case "yamux":
		return "yamux", nil
	case "h2mux":
		return "h2mux", nil
	default:
		return "", fmt.Errorf("%w: unsupported smux protocol %q (supported: smux, yamux, h2mux)", InvalidParameterErr, raw)
	}
}

// ParseBrutalBPS parses a TCP Brutal bandwidth setting into bytes per second.
// A bare positive integer is interpreted as Mbps (matching sing-box/mihomo
// shorthand); otherwise bandwidth.Parse handles units like "100mbps" or "50MB/s".
func ParseBrutalBPS(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	if n, err := strconv.ParseUint(s, 10, 64); err == nil {
		if n == 0 {
			return 0, fmt.Errorf("%w: brutal bandwidth must be > 0", InvalidParameterErr)
		}
		const maxMbps = ^uint64(0) / 1_000_000
		if n > maxMbps {
			return 0, fmt.Errorf("%w: brutal bandwidth %q overflows", InvalidParameterErr, s)
		}
		return (n * 1_000_000) / 8, nil
	}
	bps, err := bandwidth.Parse(s)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid brutal bandwidth %q: %v", InvalidParameterErr, s, err)
	}
	if bps == 0 {
		return 0, fmt.Errorf("%w: brutal bandwidth must be > 0", InvalidParameterErr)
	}
	return bps, nil
}

const BrutalMinSpeedBPS uint64 = 65536

func parseNonNegativeIntQuery(q url.Values, keys ...string) (int, error) {
	v := FirstNonEmptyQuery(q, keys...)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%w: invalid smux integer value %q", InvalidParameterErr, v)
	}
	return n, nil
}

// ParseExplicitBoolQuery reports whether the first non-empty key among keys
// parses to true, and whether it explicitly parsed to false.
func ParseExplicitBoolQuery(q url.Values, keys ...string) (val bool, explicitFalse bool) {
	v := FirstNonEmptyQuery(q, keys...)
	if v == "" {
		return false, false
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, false
	}
	return b, !b
}

// ParseSmux extracts sing-mux parameters from URL query values.
func ParseSmux(q url.Values, allowMultiplexAlias bool) (SmuxOptions, error) {
	var opts SmuxOptions
	smuxExplicitFalse := false

	if raw := strings.ToLower(strings.TrimSpace(q.Get("smux"))); raw != "" {
		switch raw {
		case "smux", "yamux", "h2mux":
			opts.Enabled = true
			opts.Protocol = raw
		default:
			b, err := strconv.ParseBool(raw)
			if err != nil {
				return SmuxOptions{}, fmt.Errorf("%w: invalid smux value %q", InvalidParameterErr, raw)
			}
			opts.Enabled = b
			if !b {
				smuxExplicitFalse = true
			}
		}
	}
	if !opts.Enabled && !smuxExplicitFalse && allowMultiplexAlias {
		if ParseBoolQuery(q, "multiplex") {
			opts.Enabled = true
		}
	}

	if protoRaw := FirstNonEmptyQuery(q, "smux_protocol", "mux_protocol"); protoRaw != "" {
		proto, err := ParseSmuxProtocol(protoRaw)
		if err != nil {
			return SmuxOptions{}, err
		}
		opts.Protocol = proto
		if !smuxExplicitFalse {
			opts.Enabled = true
		}
	}

	var err error
	opts.Padding = ParseBoolQuery(q, "smux_padding", "mux_padding")
	if opts.Concurrency, err = parseNonNegativeIntQuery(q, "mux_concurrency", "smux_concurrency", "max_streams"); err != nil {
		return SmuxOptions{}, err
	}
	if opts.IdleTimeout, err = parseNonNegativeIntQuery(q, "mux_idle_timeout", "smux_idle_timeout"); err != nil {
		return SmuxOptions{}, err
	}
	if opts.MinSpare, err = parseNonNegativeIntQuery(q, "mux_min_spare", "smux_min_spare"); err != nil {
		return SmuxOptions{}, err
	}
	if opts.MaxDialing, err = parseNonNegativeIntQuery(q, "mux_max_dialing", "smux_max_dialing"); err != nil {
		return SmuxOptions{}, err
	}

	var brutalExplicitFalse bool
	opts.Brutal, brutalExplicitFalse = ParseExplicitBoolQuery(q, "smux_brutal", "mux_brutal")
	opts.BrutalUp = strings.TrimSpace(FirstNonEmptyQuery(q, "brutal_up", "smux_brutal_up"))
	opts.BrutalDown = strings.TrimSpace(FirstNonEmptyQuery(q, "brutal_down", "smux_brutal_down"))
	var upBPS, downBPS uint64
	if opts.BrutalUp != "" {
		if upBPS, err = ParseBrutalBPS(opts.BrutalUp); err != nil {
			return SmuxOptions{}, err
		}
	}
	if opts.BrutalDown != "" {
		if downBPS, err = ParseBrutalBPS(opts.BrutalDown); err != nil {
			return SmuxOptions{}, err
		}
	}
	if opts.BrutalUp != "" && opts.BrutalDown != "" && !smuxExplicitFalse && !brutalExplicitFalse {
		opts.Brutal = true
	}
	if smuxExplicitFalse {
		opts.Brutal = false
	}
	if opts.Brutal {
		opts.Enabled = true
		if upBPS < BrutalMinSpeedBPS || downBPS < BrutalMinSpeedBPS {
			return SmuxOptions{}, fmt.Errorf("%w: smux brutal up/down bandwidth must be >= %d bytes/s", InvalidParameterErr, BrutalMinSpeedBPS)
		}
	}
	return opts, nil
}

// ExportSmux writes non-zero sing-mux options to q when opts.Enabled is true.
func ExportSmux(q *url.Values, opts SmuxOptions) {
	if !opts.Enabled {
		return
	}
	q.Set("smux", "1")
	if opts.Protocol != "" && opts.Protocol != "smux" {
		q.Set("smux_protocol", opts.Protocol)
	}
	if opts.Padding {
		q.Set("smux_padding", "1")
	}
	if opts.Concurrency > 0 {
		q.Set("mux_concurrency", strconv.Itoa(opts.Concurrency))
	}
	if opts.IdleTimeout > 0 {
		q.Set("mux_idle_timeout", strconv.Itoa(opts.IdleTimeout))
	}
	if opts.MinSpare > 0 {
		q.Set("mux_min_spare", strconv.Itoa(opts.MinSpare))
	}
	if opts.MaxDialing > 0 {
		q.Set("mux_max_dialing", strconv.Itoa(opts.MaxDialing))
	}
	if opts.Brutal {
		q.Set("smux_brutal", "1")
		if opts.BrutalUp != "" {
			q.Set("brutal_up", opts.BrutalUp)
		}
		if opts.BrutalDown != "" {
			q.Set("brutal_down", opts.BrutalDown)
		}
	}
}
