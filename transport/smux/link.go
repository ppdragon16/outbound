package smux

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
)

func init() {
	dialer.FromLinkRegister("smux", NewFromLink)
	dialer.FromLinkRegister("h2mux", NewFromLink)
	dialer.FromLinkRegister("yamux", NewFromLink)
}

// LinkConfig represents a standalone composable sing-mux hop parsed from an
// smux://, h2mux://, or yamux:// URI.
type LinkConfig struct {
	Name    string
	Options dialer.SmuxOptions
}

// New constructs a *Smux dialer wrapping parent from shared SmuxOptions.
func New(parent netproxy.Dialer, opts dialer.SmuxOptions) (*Smux, error) {
	if parent == nil {
		return nil, fmt.Errorf("smux: nil parent dialer")
	}
	if _, err := ParseProtocol(opts.Protocol); err != nil {
		return nil, err
	}
	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = 8
	}
	idleTimeout := opts.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = 300
	}
	var brutal BrutalConfig
	if opts.Brutal {
		sendBPS, err := dialer.ParseBrutalBPS(opts.BrutalUp)
		if err != nil {
			return nil, err
		}
		recvBPS, err := dialer.ParseBrutalBPS(opts.BrutalDown)
		if err != nil {
			return nil, err
		}
		if sendBPS < BrutalMinSpeedBPS || recvBPS < BrutalMinSpeedBPS {
			return nil, fmt.Errorf("smux brutal: up/down bandwidth must be >= %d bytes/s", BrutalMinSpeedBPS)
		}
		brutal = BrutalConfig{
			Enabled:    true,
			SendBPS:    sendBPS,
			ReceiveBPS: recvBPS,
		}
	}
	return &Smux{
		Dialer:      parent,
		Protocol:    strings.ToLower(strings.TrimSpace(opts.Protocol)),
		Padding:     opts.Padding,
		Brutal:      brutal,
		Concurrency: concurrency,
		IdleTimeout: time.Duration(idleTimeout) * time.Second,
		MinSpare:    opts.MinSpare,
		MaxDialing:  opts.MaxDialing,
	}, nil
}

// NewFromLink parses an smux://, h2mux://, or yamux:// link for dialer.NewFromLink.
func NewFromLink(link string) (dialer.Dialer, *dialer.Property, error) {
	cfg, err := ParseURL(link)
	if err != nil {
		return nil, nil, err
	}
	proto := cfg.Options.Protocol
	if proto == "" {
		proto = "smux"
	}
	return cfg, &dialer.Property{
		Name:     cfg.Name,
		Protocol: proto,
		Link:     cfg.ExportToURL(),
	}, nil
}

// ParseURL parses an smux://, h2mux://, or yamux:// link into a LinkConfig.
func ParseURL(link string) (*LinkConfig, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("%w: parse smux link: %v", dialer.InvalidParameterErr, err)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "smux", "h2mux", "yamux":
	default:
		return nil, fmt.Errorf("%w: unexpected smux scheme %q", dialer.InvalidParameterErr, u.Scheme)
	}
	q := u.Query()
	opts := dialer.SmuxOptions{
		Enabled:  true,
		Protocol: scheme,
	}
	if pRaw := dialer.FirstNonEmptyQuery(q, "protocol", "smux_protocol", "mux_protocol"); pRaw != "" {
		p, err := dialer.ParseSmuxProtocol(pRaw)
		if err != nil {
			return nil, err
		}
		opts.Protocol = p
	}
	opts.Padding = dialer.ParseBoolQuery(q, "padding", "smux_padding", "mux_padding")
	if v := dialer.FirstNonEmptyQuery(q, "concurrency", "mux_concurrency", "smux_concurrency", "max_streams"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("%w: invalid smux concurrency %q", dialer.InvalidParameterErr, v)
		}
		opts.Concurrency = n
	}
	if v := dialer.FirstNonEmptyQuery(q, "idle_timeout", "mux_idle_timeout", "smux_idle_timeout"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("%w: invalid smux idle_timeout %q", dialer.InvalidParameterErr, v)
		}
		opts.IdleTimeout = n
	}
	if v := dialer.FirstNonEmptyQuery(q, "min_spare", "mux_min_spare", "smux_min_spare"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("%w: invalid smux min_spare %q", dialer.InvalidParameterErr, v)
		}
		opts.MinSpare = n
	}
	if v := dialer.FirstNonEmptyQuery(q, "max_dialing", "mux_max_dialing", "smux_max_dialing"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("%w: invalid smux max_dialing %q", dialer.InvalidParameterErr, v)
		}
		opts.MaxDialing = n
	}
	var brutalExplicitFalse bool
	opts.Brutal, brutalExplicitFalse = dialer.ParseExplicitBoolQuery(q, "brutal", "smux_brutal", "mux_brutal")
	opts.BrutalUp = strings.TrimSpace(dialer.FirstNonEmptyQuery(q, "up", "brutal_up", "smux_brutal_up"))
	opts.BrutalDown = strings.TrimSpace(dialer.FirstNonEmptyQuery(q, "down", "brutal_down", "smux_brutal_down"))
	var upBPS, downBPS uint64
	if opts.BrutalUp != "" {
		if upBPS, err = dialer.ParseBrutalBPS(opts.BrutalUp); err != nil {
			return nil, err
		}
	}
	if opts.BrutalDown != "" {
		if downBPS, err = dialer.ParseBrutalBPS(opts.BrutalDown); err != nil {
			return nil, err
		}
	}
	if opts.BrutalUp != "" && opts.BrutalDown != "" && !brutalExplicitFalse {
		opts.Brutal = true
	}
	if opts.Brutal {
		if upBPS < BrutalMinSpeedBPS || downBPS < BrutalMinSpeedBPS {
			return nil, fmt.Errorf("%w: smux brutal up/down bandwidth must be >= %d bytes/s", dialer.InvalidParameterErr, BrutalMinSpeedBPS)
		}
	}
	return &LinkConfig{
		Name:    u.Fragment,
		Options: opts,
	}, nil
}

// ExportToURL serializes LinkConfig into a canonical smux:///h2mux:///yamux:// URI.
func (l *LinkConfig) ExportToURL() string {
	scheme := l.Options.Protocol
	if scheme == "" {
		scheme = "smux"
	}
	q := url.Values{}
	if l.Options.Padding {
		q.Set("padding", "1")
	}
	if l.Options.Concurrency > 0 {
		q.Set("concurrency", strconv.Itoa(l.Options.Concurrency))
	}
	if l.Options.IdleTimeout > 0 {
		q.Set("idle_timeout", strconv.Itoa(l.Options.IdleTimeout))
	}
	if l.Options.MinSpare > 0 {
		q.Set("min_spare", strconv.Itoa(l.Options.MinSpare))
	}
	if l.Options.MaxDialing > 0 {
		q.Set("max_dialing", strconv.Itoa(l.Options.MaxDialing))
	}
	if l.Options.Brutal {
		q.Set("brutal", "1")
		if l.Options.BrutalUp != "" {
			q.Set("up", l.Options.BrutalUp)
		}
		if l.Options.BrutalDown != "" {
			q.Set("down", l.Options.BrutalDown)
		}
	}
	u := url.URL{
		RawQuery: q.Encode(),
		Fragment: l.Name,
	}
	// Always include "://" so dialer.NewFromLink can split the scheme.
	out := scheme + "://"
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	if l.Name != "" {
		out += "#" + u.EscapedFragment()
	}
	return out
}

// Dialer wraps parentDialer with a configured *Smux dialer.
func (l *LinkConfig) Dialer(_ *dialer.ExtraOption, parentDialer netproxy.Dialer) (netproxy.Dialer, error) {
	return New(parentDialer, l.Options)
}
