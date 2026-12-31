// Package ech provides shared outbound Encrypted Client Hello (ECH, RFC 9849)
// configuration parsing, DNS HTTPS RR (RFC 9460) resolution with caching,
// TLS/uTLS config application, and ECHRejectionError retry handling.
package ech

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/sync/singleflight"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/pkg/logger"
)

const (
	echVersionDraft13 = 0xfe0d

	minCacheTTL     = 30 * time.Second
	maxCacheTTL     = time.Hour
	defaultRetryTTL = 10 * time.Minute
	dnsQueryTimeout = 5 * time.Second
)

// Options configures outbound ECH for a dialer or transport.
type Options struct {
	// Enabled activates ECH using DNS HTTPS RR lookup when Config is empty.
	Enabled bool `json:"enabled,omitempty"`
	// Config holds a static ECHConfigList encoded as base64 or PEM ("ECH CONFIGS").
	Config string `json:"config,omitempty"`
	// QueryServerName overrides the domain queried for DNS HTTPS records
	// (defaults to the TLS SNI).
	QueryServerName string `json:"queryServerName,omitempty"`
	// DNS overrides the DNS server (DoH "https://..." or "host:port") used
	// for HTTPS RR resolution.
	DNS string `json:"dns,omitempty"`
}

// IsEnabled reports whether ECH is requested by any field of o.
func (o Options) IsEnabled() bool {
	return o.Enabled || o.Config != "" || o.QueryServerName != ""
}

// UnmarshalJSON accepts a JSON boolean, a compact query-style string (e.g. "1",
// "<domain>+<dns>", or base64/PEM ECHConfigList), or an Options object.
func (o *Options) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*o = Options{}
		return nil
	}
	switch trimmed[0] {
	case 't', 'f':
		var b bool
		if err := json.Unmarshal(trimmed, &b); err != nil {
			return err
		}
		*o = Options{Enabled: b}
		return nil
	case '"':
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		parsed, err := ParseQueryValue(s)
		if err != nil {
			return err
		}
		*o = parsed
		return nil
	default:
		type rawOptions Options
		var raw rawOptions
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return err
		}
		*o = Options(raw)
		return nil
	}
}

// ValidateConfigList verifies that b is a well-formed RFC 9849 ECHConfigList
// containing at least one supported, structurally valid ECHConfig (version 0xfe0d).
func ValidateConfigList(b []byte) error {
	if len(b) < 6 {
		return errors.New("ech: config list too short")
	}
	listLen := int(binary.BigEndian.Uint16(b[:2]))
	if listLen == 0 || listLen != len(b)-2 {
		return fmt.Errorf("ech: invalid config list length %d (have %d bytes)", listLen, len(b)-2)
	}
	rest := b[2:]
	hasSupported := false
	for len(rest) > 0 {
		if len(rest) < 4 {
			return errors.New("ech: truncated ECHConfig header")
		}
		ver := binary.BigEndian.Uint16(rest[0:2])
		cfgLen := int(binary.BigEndian.Uint16(rest[2:4]))
		if cfgLen == 0 || len(rest) < 4+cfgLen {
			return errors.New("ech: truncated ECHConfig body")
		}
		if ver == echVersionDraft13 {
			if !validateECHConfigContents(rest[4 : 4+cfgLen]) {
				return errors.New("ech: malformed ECHConfigContents")
			}
			hasSupported = true
		}
		rest = rest[4+cfgLen:]
	}
	if !hasSupported {
		return errors.New("ech: config list contains no supported ECHConfig (0xfe0d)")
	}
	return nil
}

// validateECHConfigContents validates the RFC 9849 §4 ECHConfigContents wire layout:
//
//	config_id(1) + kem_id(2) + public_key(2+N) + cipher_suites(2+4*M) +
//	maximum_name_length(1) + public_name(1+K) + extensions(2+E).
func validateECHConfigContents(body []byte) bool {
	if len(body) < 17 {
		return false
	}
	off := 1 // config_id
	if binary.BigEndian.Uint16(body[off:off+2]) == 0 {
		return false
	}
	off += 2

	pkLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if pkLen == 0 || off+pkLen+2 > len(body) {
		return false
	}
	off += pkLen

	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if csLen == 0 || csLen%4 != 0 || off+csLen+2 > len(body) {
		return false
	}
	off += csLen

	off++ // maximum_name_length
	pnLen := int(body[off])
	off++
	if pnLen == 0 || off+pnLen+2 > len(body) {
		return false
	}
	off += pnLen

	extLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+extLen != len(body) {
		return false
	}
	for off < len(body) {
		if off+4 > len(body) {
			return false
		}
		vlen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if off+vlen > len(body) {
			return false
		}
		off += vlen
	}
	return true
}

// DecodeConfigList decodes a static ECHConfigList from PEM ("ECH CONFIGS") or
// base64 (standard/URL, padded/unpadded) and validates its wire framing.
func DecodeConfigList(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("ech: empty config")
	}
	if strings.Contains(s, "-----BEGIN ") {
		block, rest := pem.Decode([]byte(s))
		if block == nil || block.Type != "ECH CONFIGS" || len(bytes.TrimSpace(rest)) > 0 {
			return nil, errors.New("ech: invalid PEM ECH CONFIGS block")
		}
		if err := ValidateConfigList(block.Bytes); err != nil {
			return nil, err
		}
		return block.Bytes, nil
	}
	hasSpace := strings.IndexByte(s, ' ') >= 0
	clean := s
	if strings.ContainsAny(clean, " \t\r\n") {
		clean = strings.Map(func(r rune) rune {
			switch r {
			case ' ', '\t', '\r', '\n':
				return -1
			default:
				return r
			}
		}, clean)
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(clean); err == nil {
			if verr := ValidateConfigList(b); verr == nil {
				return b, nil
			}
		}
	}
	// url.URL.Query() decodes unescaped '+' in standard base64 query values
	// into ' '. Retry with ' ' restored to '+' before rejecting.
	if hasSpace {
		restored := strings.Map(func(r rune) rune {
			switch r {
			case ' ':
				return '+'
			case '\t', '\r', '\n':
				return -1
			default:
				return r
			}
		}, s)
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding,
			base64.RawStdEncoding,
		} {
			if b, err := enc.DecodeString(restored); err == nil {
				if verr := ValidateConfigList(b); verr == nil {
					return b, nil
				}
			}
		}
	}
	return nil, errors.New("ech: invalid base64 or malformed ECHConfigList")
}

// ParseQueryValue parses a compact ?ech= query value. Supported forms:
//   - "1", "true", "on" -> enabled (DNS HTTPS RR lookup)
//   - "0", "false", "off", "" -> disabled
//   - base64 / PEM ECHConfigList -> enabled with static Config
//   - "<domain>+<dns>" (Xray share-link syntax, including unescaped '+' decoded as ' ')
func ParseQueryValue(raw string) (Options, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return Options{}, nil
	}
	switch strings.ToLower(v) {
	case "0", "false", "off":
		return Options{}, nil
	case "1", "true", "on":
		return Options{Enabled: true}, nil
	}
	if _, err := DecodeConfigList(v); err == nil {
		return Options{
			Enabled: true,
			Config:  v,
		}, nil
	}
	if domain, dnsAddr, ok := strings.Cut(v, "+"); ok {
		domain = strings.TrimSpace(domain)
		dnsAddr = strings.TrimSpace(dnsAddr)
		if domain == "" && dnsAddr == "" {
			return Options{}, fmt.Errorf("ech: invalid ech query value %q", raw)
		}
		if dnsAddr != "" {
			if err := ValidateDNS(dnsAddr); err != nil {
				return Options{}, err
			}
		}
		return Options{
			Enabled:         true,
			QueryServerName: domain,
			DNS:             dnsAddr,
		}, nil
	}
	// Real-world Xray share links often leave '+' unescaped in ?ech=<domain>+<dns>,
	// which url.URL.Query() decodes to a single ASCII space.
	if domain, dnsAddr, ok := strings.Cut(v, " "); ok {
		domain = strings.TrimSpace(domain)
		dnsAddr = strings.TrimSpace(dnsAddr)
		if domain != "" && dnsAddr != "" && ValidateDNS(dnsAddr) == nil {
			return Options{
				Enabled:         true,
				QueryServerName: domain,
				DNS:             dnsAddr,
			}, nil
		}
	}
	return Options{}, fmt.Errorf("ech: invalid ech query value %q", raw)
}

// ValidateDNS validates an ECH DNS server specification: empty, "https://...",
// "udp://host[:port]", "tcp://host[:port]", "host:port", or a bare IP.
func ValidateDNS(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "https://") {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return fmt.Errorf("ech: invalid DoH URL %q", raw)
		}
		return nil
	}
	addr := raw
	if strings.HasPrefix(lower, "udp://") || strings.HasPrefix(lower, "tcp://") {
		addr = raw[6:]
	}
	if addr == "" || strings.Contains(addr, "://") || strings.ContainsAny(addr, "/ \t\r\n") {
		return fmt.Errorf("ech: invalid DNS address %q", raw)
	}
	if host, port, err := net.SplitHostPort(addr); err == nil {
		if host == "" || port == "" {
			return fmt.Errorf("ech: invalid DNS address %q", raw)
		}
		if p, perr := strconv.Atoi(port); perr != nil || p < 1 || p > 65535 {
			return fmt.Errorf("ech: invalid DNS port in %q", raw)
		}
		return nil
	}
	if _, err := netip.ParseAddr(addr); err == nil {
		return nil
	}
	return fmt.Errorf("ech: invalid DNS address %q (expected https://..., host:port, or IP)", raw)
}

const maxECHCacheEntries = 64

type echCacheEntry struct {
	list     []byte
	expireAt time.Time
}

// State holds runtime ECH resolution state and cache for one dialer.
// A nil *State indicates ECH is disabled.
type State struct {
	staticConfig    []byte
	queryServerName string
	dnsServer       string

	mu       sync.RWMutex
	cache    map[string]echCacheEntry
	cached   []byte
	expireAt time.Time

	sf singleflight.Group
}

func (s *State) cacheKey(serverName string) string {
	qname := s.queryServerName
	if qname == "" {
		qname = serverName
	}
	return strings.TrimSuffix(strings.TrimSpace(qname), ".")
}

func (s *State) putCacheLocked(qname string, list []byte, expireAt time.Time) {
	if s.cache == nil {
		s.cache = make(map[string]echCacheEntry)
	}
	if _, exists := s.cache[qname]; !exists && len(s.cache) >= maxECHCacheEntries {
		now := time.Now()
		for k, e := range s.cache {
			if !now.Before(e.expireAt) {
				delete(s.cache, k)
			}
		}
		if len(s.cache) >= maxECHCacheEntries {
			var oldestKey string
			var oldestExp time.Time
			first := true
			for k, e := range s.cache {
				if first || e.expireAt.Before(oldestExp) {
					oldestKey = k
					oldestExp = e.expireAt
					first = false
				}
			}
			if !first {
				delete(s.cache, oldestKey)
			}
		}
	}
	s.cache[qname] = echCacheEntry{list: list, expireAt: expireAt}
}

// NewState constructs a *State from opts, returning (nil, nil) when ECH is
// disabled. Static ECH configs and DNS server syntax are validated upfront.
func NewState(opts Options) (*State, error) {
	if !opts.IsEnabled() {
		return nil, nil
	}
	if err := ValidateDNS(opts.DNS); err != nil {
		return nil, err
	}
	var staticCfg []byte
	if opts.Config != "" {
		var err error
		staticCfg, err = DecodeConfigList(opts.Config)
		if err != nil {
			return nil, err
		}
	}
	return &State{
		staticConfig:    staticCfg,
		queryServerName: strings.TrimSpace(opts.QueryServerName),
		dnsServer:       strings.TrimSpace(opts.DNS),
	}, nil
}

// Resolve returns the active ECHConfigList for serverName, consulting the
// in-memory cache (including any retry_configs received from prior rejections),
// static config, or DNS HTTPS RR lookup (deduplicated via singleflight).
func (s *State) Resolve(ctx context.Context, serverName string) ([]byte, error) {
	if s == nil {
		return nil, nil
	}
	qname := s.cacheKey(serverName)
	now := time.Now()
	s.mu.RLock()
	if s.cache != nil {
		if entry, ok := s.cache[qname]; ok && len(entry.list) > 0 && now.Before(entry.expireAt) {
			cfg := entry.list
			s.mu.RUnlock()
			return cfg, nil
		}
	}
	if len(s.cached) > 0 && now.Before(s.expireAt) {
		cfg := s.cached
		s.mu.RUnlock()
		return cfg, nil
	}
	s.mu.RUnlock()

	if len(s.staticConfig) > 0 {
		return s.staticConfig, nil
	}

	if qname == "" {
		return nil, errors.New("ech: empty server name for DNS HTTPS lookup")
	}
	if common.CouldBeIP(qname) {
		if _, err := netip.ParseAddr(qname); err == nil {
			return nil, fmt.Errorf("ech: cannot query DNS HTTPS record for IP literal %q (set ech_query_server_name or static ech_config)", qname)
		}
	}

	ch := s.sf.DoChan(qname, func() (any, error) {
		// Use a bounded independent context so one cancelled caller cannot
		// abort a shared lookup for other waiting callers.
		qctx, cancel := context.WithTimeout(context.Background(), dnsQueryTimeout)
		defer cancel()
		list, ttl, err := resolveHTTPSRecord(qctx, qname, s.dnsServer)
		if err != nil {
			return nil, err
		}
		if err := ValidateConfigList(list); err != nil {
			return nil, err
		}
		ttl = max(minCacheTTL, min(maxCacheTTL, ttl))
		s.mu.Lock()
		s.putCacheLocked(qname, list, time.Now().Add(ttl))
		s.mu.Unlock()
		return list, nil
	})

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.([]byte), nil
	}
}

// Update validates and caches a server-supplied ECH retry config list (from
// ECHRejectionError) so subsequent handshakes immediately use the rotated keys.
// It reports whether retryConfigList was valid and cached.
func (s *State) Update(retryConfigList []byte) bool {
	if s == nil || len(retryConfigList) == 0 {
		return false
	}
	if err := ValidateConfigList(retryConfigList); err != nil {
		return false
	}
	cp := append([]byte(nil), retryConfigList...)
	exp := time.Now().Add(defaultRetryTTL)
	s.mu.Lock()
	if s.queryServerName != "" {
		s.putCacheLocked(s.cacheKey(""), cp, exp)
	} else {
		clear(s.cache)
		s.cached = cp
		s.expireAt = exp
	}
	s.mu.Unlock()
	return true
}

func (s *State) updateFor(serverName string, retryConfigList []byte) bool {
	if s == nil || len(retryConfigList) == 0 {
		return false
	}
	if err := ValidateConfigList(retryConfigList); err != nil {
		return false
	}
	cp := append([]byte(nil), retryConfigList...)
	key := s.cacheKey(serverName)
	exp := time.Now().Add(defaultRetryTTL)
	s.mu.Lock()
	s.putCacheLocked(key, cp, exp)
	s.mu.Unlock()
	return true
}

// HandleRejection extracts server-supplied retry_configs from err, validates
// and caches them on s, and reports whether the caller should retry once per
// RFC 9849 §6.1.6. Invalid or unsupported retry_configs return (nil, false).
func (s *State) HandleRejection(serverName string, err error) ([]byte, bool) {
	if s == nil || err == nil {
		return nil, false
	}
	retryList, ok := ExtractRetryConfigs(err)
	if !ok || !s.updateFor(serverName, retryList) {
		return nil, false
	}
	logger.Debugf("ech: server rejected ECH for %s; retrying once with %d-byte retry_configs", serverName, len(retryList))
	return retryList, true
}

// ApplyUTLS installs echList on cfg, enforces TLS 1.3 bounds, and allows
// retry_configs acceptance when cfg.InsecureSkipVerify is explicitly enabled
// without custom certificate verification (e.g. certificate pinning).
func ApplyUTLS(cfg *utls.Config, echList []byte) {
	if cfg == nil || len(echList) == 0 {
		return
	}
	cfg.EncryptedClientHelloConfigList = echList
	if cfg.MinVersion != 0 && cfg.MinVersion < utls.VersionTLS13 {
		cfg.MinVersion = utls.VersionTLS13
	}
	if cfg.MaxVersion != 0 && cfg.MaxVersion < utls.VersionTLS13 {
		cfg.MaxVersion = utls.VersionTLS13
	}
	if cfg.InsecureSkipVerify &&
		cfg.VerifyPeerCertificate == nil &&
		cfg.VerifyConnection == nil &&
		cfg.EncryptedClientHelloRejectionVerify == nil {
		cfg.EncryptedClientHelloRejectionVerify = acceptInsecureRejectionUTLS
	}
}

// ApplyStdTLS installs echList on a stdlib *tls.Config, enforces TLS 1.3
// bounds, and allows retry_configs acceptance when cfg.InsecureSkipVerify is
// enabled without custom certificate verification.
func ApplyStdTLS(cfg *tls.Config, echList []byte) {
	if cfg == nil || len(echList) == 0 {
		return
	}
	cfg.EncryptedClientHelloConfigList = echList
	if cfg.MinVersion != 0 && cfg.MinVersion < tls.VersionTLS13 {
		cfg.MinVersion = tls.VersionTLS13
	}
	if cfg.MaxVersion != 0 && cfg.MaxVersion < tls.VersionTLS13 {
		cfg.MaxVersion = tls.VersionTLS13
	}
	if cfg.InsecureSkipVerify &&
		cfg.VerifyPeerCertificate == nil &&
		cfg.VerifyConnection == nil &&
		cfg.EncryptedClientHelloRejectionVerify == nil {
		cfg.EncryptedClientHelloRejectionVerify = acceptInsecureRejectionStdTLS
	}
}

func acceptInsecureRejectionUTLS(utls.ConnectionState) error  { return nil }
func acceptInsecureRejectionStdTLS(tls.ConnectionState) error { return nil }

// ExtractRetryConfigs extracts a non-empty RetryConfigList from either a
// *utls.ECHRejectionError or a stdlib *tls.ECHRejectionError anywhere in err's chain.
func ExtractRetryConfigs(err error) ([]byte, bool) {
	if err == nil {
		return nil, false
	}
	if utlsRej, ok := errors.AsType[*utls.ECHRejectionError](err); ok && len(utlsRej.RetryConfigList) > 0 {
		return utlsRej.RetryConfigList, true
	}
	if stdRej, ok := errors.AsType[*tls.ECHRejectionError](err); ok && len(stdRej.RetryConfigList) > 0 {
		return stdRej.RetryConfigList, true
	}
	return nil, false
}

// DialRetry resolves ECH config for state (if non-nil), invokes attempt, and on
// an ECHRejectionError carrying valid retry_configs caches them and retries
// attempt once per RFC 9849 §6.1.6. When state is nil, attempt is invoked once
// directly with nil echList and zero overhead.
func DialRetry[T any](ctx context.Context, state *State, serverName string, attempt func(ctx context.Context, echList []byte) (T, error)) (T, error) {
	if state == nil {
		return attempt(ctx, nil)
	}
	echList, err := state.Resolve(ctx, serverName)
	if err != nil {
		var zero T
		return zero, err
	}
	res, err := attempt(ctx, echList)
	if err == nil {
		return res, nil
	}
	if retryList, ok := state.HandleRejection(serverName, err); ok {
		return attempt(ctx, retryList)
	}
	var zero T
	return zero, err
}
