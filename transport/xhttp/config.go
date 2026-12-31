// Package xhttp implements the Xray-core XHTTP (SplitHTTP) client transport,
// supporting auto/stream-one/stream-up/packet-up modes over HTTP/1.1, HTTP/2,
// and HTTP/3 with x-padding, XMUX connection reuse, and split downloadSettings.
package xhttp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	randv2 "math/rand/v2"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

const (
	PlacementQueryInHeader = "queryInHeader"
	PlacementCookie        = "cookie"
	PlacementHeader        = "header"
	PlacementQuery         = "query"
	PlacementPath          = "path"
	PlacementBody          = "body"
	PlacementAuto          = "auto"
)

const (
	ModeAuto      = "auto"
	ModeStreamOne = "stream-one"
	ModeStreamUp  = "stream-up"
	ModePacketUp  = "packet-up"
)

// Range represents an inclusive integer range [Min, Max].
type Range struct {
	Min int
	Max int
}

// Rand returns a uniformly sampled value in [Min, Max].
func (r Range) Rand() int {
	if r.Min >= r.Max {
		return r.Min
	}
	span := uint64(r.Max) - uint64(r.Min)
	if span == math.MaxUint64 {
		return r.Min + int(randv2.Uint64())
	}
	return r.Min + int(randv2.Uint64N(span+1))
}

// ParseRange parses s as "N" or "min-max", falling back to fallback when s is blank.
func ParseRange(s, fallback string) (Range, error) {
	if strings.TrimSpace(s) == "" {
		return parseRange(fallback)
	}
	return parseRange(s)
}

func parseRange(s string) (Range, error) {
	s = strings.TrimSpace(s)
	if left, right, ok := strings.Cut(s, "-"); ok {
		minVal, err := strconv.Atoi(strings.TrimSpace(left))
		if err != nil {
			return Range{}, fmt.Errorf("invalid range %q: %w", s, err)
		}
		maxVal, err := strconv.Atoi(strings.TrimSpace(right))
		if err != nil {
			return Range{}, fmt.Errorf("invalid range %q: %w", s, err)
		}
		if minVal < 0 || maxVal < minVal {
			return Range{}, fmt.Errorf("invalid range %q", s)
		}
		return Range{Min: minVal, Max: maxVal}, nil
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 {
		return Range{}, fmt.Errorf("invalid range %q", s)
	}
	return Range{Min: v, Max: v}, nil
}

// FlexibleRange accepts Xray-core JSON range values encoded as a string
// ("100-1000" / "30"), a number (1000000), or an object ({"from":100,"to":1000}).
type FlexibleRange string

func (f *FlexibleRange) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = ""
		return nil
	}
	switch trimmed[0] {
	case '"':
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s != "" {
			if _, err := parseRange(s); err != nil {
				return fmt.Errorf("xhttp: %w", err)
			}
		}
		*f = FlexibleRange(s)
		return nil
	case '{':
		var obj struct {
			From int `json:"from"`
			To   int `json:"to"`
		}
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return err
		}
		if obj.From < 0 || obj.To < obj.From {
			return fmt.Errorf("xhttp: invalid range object %s", string(trimmed))
		}
		if obj.From == obj.To {
			*f = FlexibleRange(strconv.Itoa(obj.From))
		} else {
			*f = FlexibleRange(strconv.Itoa(obj.From) + "-" + strconv.Itoa(obj.To))
		}
		return nil
	default:
		var num json.Number
		if err := json.Unmarshal(trimmed, &num); err != nil {
			return fmt.Errorf("xhttp: invalid range value %s: %w", string(trimmed), err)
		}
		i, err := num.Int64()
		if err != nil || i < 0 {
			return fmt.Errorf("xhttp: invalid numeric range %s", string(trimmed))
		}
		*f = FlexibleRange(strconv.FormatInt(i, 10))
		return nil
	}
}

// ReuseConfig configures XMUX connection pool reuse and rotation.
type ReuseConfig struct {
	MaxConcurrency   string
	MaxConnections   string
	CMaxReuseTimes   string
	HMaxRequestTimes string
	HMaxReusableSecs string
	HKeepAlivePeriod int // seconds; 0 = protocol default, < 0 = disabled
}

func (c *ReuseConfig) ResolveManagerConfig() (maxConcurrency, maxConnections Range, err error) {
	if c == nil {
		return Range{}, Range{}, nil
	}
	maxConcurrency, err = ParseRange(c.MaxConcurrency, "0")
	if err != nil {
		return Range{}, Range{}, fmt.Errorf("xhttp: invalid max-concurrency: %w", err)
	}
	maxConnections, err = ParseRange(c.MaxConnections, "0")
	if err != nil {
		return Range{}, Range{}, fmt.Errorf("xhttp: invalid max-connections: %w", err)
	}
	return maxConcurrency, maxConnections, nil
}

func (c *ReuseConfig) ResolveEntryConfig() (cMaxReuseTimes, hMaxRequestTimes, hMaxReusableSecs Range, err error) {
	if c == nil {
		return Range{}, Range{}, Range{}, nil
	}
	cMaxReuseTimes, err = ParseRange(c.CMaxReuseTimes, "0")
	if err != nil {
		return Range{}, Range{}, Range{}, fmt.Errorf("xhttp: invalid c-max-reuse-times: %w", err)
	}
	hMaxRequestTimes, err = ParseRange(c.HMaxRequestTimes, "0")
	if err != nil {
		return Range{}, Range{}, Range{}, fmt.Errorf("xhttp: invalid h-max-request-times: %w", err)
	}
	hMaxReusableSecs, err = ParseRange(c.HMaxReusableSecs, "0")
	if err != nil {
		return Range{}, Range{}, Range{}, fmt.Errorf("xhttp: invalid h-max-reusable-secs: %w", err)
	}
	return cMaxReuseTimes, hMaxRequestTimes, hMaxReusableSecs, nil
}

// ExtraXMUX mirrors Xray-core's xmux JSON object inside ?extra=.
type ExtraXMUX struct {
	MaxConcurrency   FlexibleRange `json:"maxConcurrency"`
	MaxConnections   FlexibleRange `json:"maxConnections"`
	CMaxReuseTimes   FlexibleRange `json:"cMaxReuseTimes"`
	HMaxRequestTimes FlexibleRange `json:"hMaxRequestTimes"`
	HMaxReusableSecs FlexibleRange `json:"hMaxReusableSecs"`
	HKeepAlivePeriod int           `json:"hKeepAlivePeriod"`
}

// ToReuseConfig converts ExtraXMUX to ReuseConfig (returns nil for a nil receiver).
func (x *ExtraXMUX) ToReuseConfig() *ReuseConfig {
	if x == nil {
		return nil
	}
	return &ReuseConfig{
		MaxConcurrency:   string(x.MaxConcurrency),
		MaxConnections:   string(x.MaxConnections),
		CMaxReuseTimes:   string(x.CMaxReuseTimes),
		HMaxRequestTimes: string(x.HMaxRequestTimes),
		HMaxReusableSecs: string(x.HMaxReusableSecs),
		HKeepAlivePeriod: x.HKeepAlivePeriod,
	}
}

// DownloadTLSSettings mirrors downloadSettings.tlsSettings in Xray's ?extra= JSON.
type DownloadTLSSettings struct {
	ServerName    string   `json:"serverName"`
	ALPN          []string `json:"alpn"`
	Fingerprint   string   `json:"fingerprint"`
	AllowInsecure bool     `json:"allowInsecure"`
	ECHConfigList string   `json:"echConfigList"`
}

// DownloadRealitySettings mirrors downloadSettings.realitySettings in Xray's ?extra= JSON.
type DownloadRealitySettings struct {
	ServerName  string `json:"serverName"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"publicKey"`
	ShortId     string `json:"shortId"`
	SpiderX     string `json:"spiderX"`
}

// DownloadXHTTPSettings mirrors downloadSettings.xhttpSettings in Xray's ?extra= JSON.
type DownloadXHTTPSettings struct {
	Host          string            `json:"host"`
	Path          string            `json:"path"`
	Headers       map[string]string `json:"headers"`
	NoGRPCHeader  *bool             `json:"noGRPCHeader"`
	XPaddingBytes FlexibleRange     `json:"xPaddingBytes"`
	XMUX          *ExtraXMUX        `json:"xmux"`
	Extra         *ExtraConfig      `json:"extra"`
}

// DownloadSettings mirrors Xray's extra.downloadSettings for split uplink/downlink.
type DownloadSettings struct {
	Address         string                   `json:"address"`
	Port            int                      `json:"port"`
	Network         string                   `json:"network"`
	Security        string                   `json:"security"`
	TLSSettings     *DownloadTLSSettings     `json:"tlsSettings"`
	RealitySettings *DownloadRealitySettings `json:"realitySettings"`
	XHTTPSettings   *DownloadXHTTPSettings   `json:"xhttpSettings"`
}

// ExtraConfig mirrors Xray-core's XHTTP ?extra= JSON parameter.
type ExtraConfig struct {
	Headers              map[string]string `json:"headers"`
	NoGRPCHeader         bool              `json:"noGRPCHeader"`
	XPaddingBytes        FlexibleRange     `json:"xPaddingBytes"`
	XPaddingObfsMode     bool              `json:"xPaddingObfsMode"`
	XPaddingKey          string            `json:"xPaddingKey"`
	XPaddingHeader       string            `json:"xPaddingHeader"`
	XPaddingPlacement    string            `json:"xPaddingPlacement"`
	XPaddingMethod       string            `json:"xPaddingMethod"`
	UplinkHTTPMethod     string            `json:"uplinkHTTPMethod"`
	SessionPlacement     string            `json:"sessionPlacement"`
	SessionIDPlacement   string            `json:"sessionIDPlacement"`
	SessionKey           string            `json:"sessionKey"`
	SessionIDKey         string            `json:"sessionIDKey"`
	SessionIDTable       string            `json:"sessionIDTable"`
	SessionIDLength      FlexibleRange     `json:"sessionIDLength"`
	SeqPlacement         string            `json:"seqPlacement"`
	SeqKey               string            `json:"seqKey"`
	UplinkDataPlacement  string            `json:"uplinkDataPlacement"`
	UplinkDataKey        string            `json:"uplinkDataKey"`
	UplinkChunkSize      FlexibleRange     `json:"uplinkChunkSize"`
	ScMaxEachPostBytes   FlexibleRange     `json:"scMaxEachPostBytes"`
	ScMinPostsIntervalMs FlexibleRange     `json:"scMinPostsIntervalMs"`
	XMUX                 *ExtraXMUX        `json:"xmux"`
	DownloadSettings     *DownloadSettings `json:"downloadSettings"`
}

// ParseExtraJSON parses Xray's ?extra= JSON string. An empty/whitespace input
// returns (nil, nil).
func ParseExtraJSON(raw string) (*ExtraConfig, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	var extra ExtraConfig
	if err := json.Unmarshal([]byte(trimmed), &extra); err != nil {
		return nil, fmt.Errorf("xhttp: invalid extra JSON: %w", err)
	}
	return &extra, nil
}

// Config configures XHTTP wire formatting, padding, session placement, XMUX,
// and optional split download configuration.
type Config struct {
	Scheme               string // "https" (default) or "http"
	Host                 string
	Path                 string
	Mode                 string
	Headers              map[string]string
	DefaultHeaders       http.Header // browser headers derived from fingerprint
	NoGRPCHeader         bool
	XPaddingBytes        string
	XPaddingObfsMode     bool
	XPaddingKey          string
	XPaddingHeader       string
	XPaddingPlacement    string
	XPaddingMethod       string
	UplinkHTTPMethod     string
	SessionPlacement     string
	SessionKey           string
	SessionTable         string
	SessionLength        string
	SeqPlacement         string
	SeqKey               string
	UplinkDataPlacement  string
	UplinkDataKey        string
	UplinkChunkSize      string
	ScMaxEachPostBytes   string
	ScMinPostsIntervalMs string
	ReuseConfig          *ReuseConfig
	DownloadConfig       *Config

	// Pre-parsed values populated by prepare() so request hot paths do zero
	// range-string parsing or path normalization.
	prepared           bool
	baseURL            string
	baseURLObj         url.URL
	formattedHost      string
	normPath           string
	baseHeaders        http.Header
	method             string
	sessionPlacement   string
	seqPlacement       string
	sessionKey         string
	sessionKeyEsc      string
	seqKey             string
	seqKeyEsc          string
	uplinkPlacement    string
	uplinkDataKey      string
	paddingPlacement   string
	paddingKey         string
	paddingKeyEsc      string
	paddingHeader      string
	paddingMethod      PaddingMethod
	paddingQueryPrefix string
	xPaddingBytes      Range
	scMaxEachPostBytes Range
	scMinPostsInterval Range
	uplinkChunkSize    Range
}

func (c *Config) NormalizedMode() string {
	if c.Mode == "" {
		return ModeAuto
	}
	return strings.ToLower(strings.TrimSpace(c.Mode))
}

func (c *Config) EffectiveMode(hasReality bool) string {
	mode := c.NormalizedMode()
	if mode != ModeAuto {
		return mode
	}
	if hasReality {
		if c.DownloadConfig != nil {
			return ModeStreamUp
		}
		return ModeStreamOne
	}
	return ModePacketUp
}

func (c *Config) NormalizedScheme() string {
	if strings.EqualFold(c.Scheme, "http") {
		return "http"
	}
	return "https"
}

func (c *Config) NormalizedPath() string {
	if c.prepared {
		return c.normPath
	}
	return c.computeNormalizedPath()
}

func (c *Config) computeNormalizedPath() string {
	path := c.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if c.GetNormalizedSessionPlacement() == PlacementPath ||
		c.GetNormalizedSeqPlacement() == PlacementPath {
		if !strings.HasSuffix(path, "/") {
			path += "/"
		}
	}
	return path
}

func (c *Config) GetNormalizedUplinkHTTPMethod() string {
	if c.UplinkHTTPMethod == "" {
		return http.MethodPost
	}
	return strings.ToUpper(c.UplinkHTTPMethod)
}

func (c *Config) GetNormalizedSessionPlacement() string {
	if c.SessionPlacement == "" || c.SessionPlacement == PlacementAuto {
		return PlacementPath
	}
	return c.SessionPlacement
}

func (c *Config) GetNormalizedSeqPlacement() string {
	if c.SeqPlacement == "" || c.SeqPlacement == PlacementAuto {
		return PlacementPath
	}
	return c.SeqPlacement
}

func (c *Config) GetNormalizedUplinkDataPlacement() string {
	if c.UplinkDataPlacement == "" {
		return PlacementBody
	}
	return c.UplinkDataPlacement
}

func (c *Config) GetNormalizedSessionKey() string {
	if c.SessionKey != "" {
		return c.SessionKey
	}
	switch c.GetNormalizedSessionPlacement() {
	case PlacementHeader:
		return "X-Session"
	case PlacementCookie, PlacementQuery:
		return "x_session"
	default:
		return ""
	}
}

func (c *Config) GetNormalizedSeqKey() string {
	if c.SeqKey != "" {
		return c.SeqKey
	}
	switch c.GetNormalizedSeqPlacement() {
	case PlacementHeader:
		return "X-Seq"
	case PlacementCookie, PlacementQuery:
		return "x_seq"
	default:
		return ""
	}
}

func (c *Config) GetNormalizedUplinkDataKey() string {
	if c.UplinkDataKey != "" {
		return c.UplinkDataKey
	}
	switch c.GetNormalizedUplinkDataPlacement() {
	case PlacementHeader:
		return "X-Data"
	case PlacementCookie:
		return "x_data"
	default:
		return ""
	}
}

func (c *Config) GetNormalizedXPaddingBytes() (Range, error) {
	r, err := ParseRange(c.XPaddingBytes, "100-1000")
	if err != nil {
		return Range{}, fmt.Errorf("xhttp: invalid x-padding-bytes: %w", err)
	}
	return r, nil
}

func (c *Config) GetNormalizedScMaxEachPostBytes() (Range, error) {
	r, err := ParseRange(c.ScMaxEachPostBytes, "1000000")
	if err != nil {
		return Range{}, fmt.Errorf("xhttp: invalid sc-max-each-post-bytes: %w", err)
	}
	if r.Min <= 0 || r.Max <= 0 {
		return Range{}, errors.New("xhttp: sc-max-each-post-bytes must be greater than zero")
	}
	return r, nil
}

func (c *Config) GetNormalizedScMinPostsIntervalMs() (Range, error) {
	r, err := ParseRange(c.ScMinPostsIntervalMs, "30")
	if err != nil {
		return Range{}, fmt.Errorf("xhttp: invalid sc-min-posts-interval-ms: %w", err)
	}
	if r.Max == 0 {
		return Range{}, errors.New("xhttp: sc-min-posts-interval-ms must be greater than zero")
	}
	return r, nil
}

func (c *Config) GetNormalizedUplinkChunkSize() (Range, error) {
	r, err := ParseRange(c.UplinkChunkSize, "0")
	if err != nil {
		return Range{}, fmt.Errorf("xhttp: invalid uplink-chunk-size: %w", err)
	}
	if r.Max == 0 {
		switch c.GetNormalizedUplinkDataPlacement() {
		case PlacementCookie:
			return Range{Min: 2048, Max: 3072}, nil
		case PlacementHeader:
			return Range{Min: 3072, Max: 4096}, nil
		default:
			return c.GetNormalizedScMaxEachPostBytes()
		}
	}
	if r.Min < 64 {
		r.Min = 64
		if r.Max < 64 {
			r.Max = 64
		}
	}
	return r, nil
}

// prepare pre-parses and validates all range/placement fields once at client
// construction time.
func (c *Config) prepare() error {
	padRange, err := c.GetNormalizedXPaddingBytes()
	if err != nil {
		return err
	}
	maxPost, err := c.GetNormalizedScMaxEachPostBytes()
	if err != nil {
		return err
	}
	minInterval, err := c.GetNormalizedScMinPostsIntervalMs()
	if err != nil {
		return err
	}
	chunkSize, err := c.GetNormalizedUplinkChunkSize()
	if err != nil {
		return err
	}

	c.xPaddingBytes = padRange
	c.scMaxEachPostBytes = maxPost
	c.scMinPostsInterval = minInterval
	c.uplinkChunkSize = chunkSize
	c.method = c.GetNormalizedUplinkHTTPMethod()
	c.sessionPlacement = c.GetNormalizedSessionPlacement()
	c.seqPlacement = c.GetNormalizedSeqPlacement()
	switch c.sessionPlacement {
	case PlacementPath, PlacementQuery, PlacementHeader, PlacementCookie:
	default:
		return fmt.Errorf("xhttp: unsupported sessionPlacement %q", c.sessionPlacement)
	}
	switch c.seqPlacement {
	case PlacementPath, PlacementQuery, PlacementHeader, PlacementCookie:
	default:
		return fmt.Errorf("xhttp: unsupported seqPlacement %q", c.seqPlacement)
	}
	c.sessionKey = c.GetNormalizedSessionKey()
	c.seqKey = c.GetNormalizedSeqKey()
	if c.sessionPlacement == PlacementHeader {
		c.sessionKey = textproto.CanonicalMIMEHeaderKey(c.sessionKey)
	} else if c.sessionPlacement == PlacementQuery {
		c.sessionKeyEsc = url.QueryEscape(c.sessionKey)
	}
	if c.seqPlacement == PlacementHeader {
		c.seqKey = textproto.CanonicalMIMEHeaderKey(c.seqKey)
	} else if c.seqPlacement == PlacementQuery {
		c.seqKeyEsc = url.QueryEscape(c.seqKey)
	}
	c.uplinkPlacement = c.GetNormalizedUplinkDataPlacement()
	switch c.uplinkPlacement {
	case PlacementBody, PlacementAuto, PlacementHeader, PlacementCookie:
	default:
		return fmt.Errorf("xhttp: unsupported uplinkDataPlacement %q", c.uplinkPlacement)
	}
	if c.XPaddingObfsMode && c.XPaddingPlacement != "" && c.XPaddingPlacement != PlacementAuto {
		switch c.XPaddingPlacement {
		case PlacementHeader, PlacementQueryInHeader, PlacementCookie, PlacementQuery:
		default:
			return fmt.Errorf("xhttp: unsupported xPaddingPlacement %q", c.XPaddingPlacement)
		}
	}
	c.uplinkDataKey = c.GetNormalizedUplinkDataKey()
	if c.uplinkPlacement == PlacementHeader {
		c.uplinkDataKey = textproto.CanonicalMIMEHeaderKey(c.uplinkDataKey)
	}
	c.formattedHost = formatHost(c.Host)
	c.normPath = c.computeNormalizedPath()
	c.baseURLObj = url.URL{
		Scheme: c.NormalizedScheme(),
		Host:   c.formattedHost,
		Path:   c.normPath,
	}
	c.baseURL = c.baseURLObj.String()
	pCfg := c.resolvePaddingConfig(c.baseURL, 0)
	c.paddingPlacement = pCfg.Placement.Placement
	c.paddingKey = pCfg.Placement.Key
	c.paddingKeyEsc = url.QueryEscape(c.paddingKey)
	c.paddingHeader = pCfg.Placement.Header
	if c.paddingHeader != "" {
		c.paddingHeader = textproto.CanonicalMIMEHeaderKey(c.paddingHeader)
	}
	c.paddingMethod = pCfg.Method
	if c.paddingPlacement == PlacementQueryInHeader && c.paddingKey != "" {
		c.paddingQueryPrefix = c.baseURL + "?" + c.paddingKey + "="
	}
	c.baseHeaders = c.buildBaseHeaders()
	c.prepared = true
	return nil
}

func (c *Config) newRequest(ctx context.Context, method string, body io.Reader) (*http.Request, error) {
	var u url.URL
	if c.prepared {
		u = c.baseURLObj
	} else {
		u = url.URL{
			Scheme: c.NormalizedScheme(),
			Host:   formatHost(c.Host),
			Path:   c.computeNormalizedPath(),
		}
	}
	req := &http.Request{
		Method:     method,
		URL:        &u,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Host:       u.Host,
	}
	if body != nil {
		if rc, ok := body.(io.ReadCloser); ok {
			req.Body = rc
		} else {
			req.Body = io.NopCloser(body)
		}
	}
	return req.WithContext(ctx), nil
}

func formatHost(host string) string {
	if host != "" && !strings.HasPrefix(host, "[") && strings.Contains(host, ":") {
		if _, _, err := net.SplitHostPort(host); err != nil {
			return "[" + host + "]"
		}
	}
	return host
}

func (c *Config) requestBaseURL() string {
	if c.prepared {
		return c.baseURL
	}
	u := url.URL{
		Scheme: c.NormalizedScheme(),
		Host:   formatHost(c.Host),
		Path:   c.computeNormalizedPath(),
	}
	return u.String()
}

func (c *Config) paddingRange() (Range, error) {
	if c.prepared {
		return c.xPaddingBytes, nil
	}
	return c.GetNormalizedXPaddingBytes()
}

func (c *Config) chunkRange() (Range, error) {
	if c.prepared {
		return c.uplinkChunkSize, nil
	}
	return c.GetNormalizedUplinkChunkSize()
}

// buildBaseHeaders precomputes immutable header slices once at prepare() time.
func (c *Config) buildBaseHeaders() http.Header {
	h := make(http.Header, len(c.Headers)+len(c.DefaultHeaders)+6)
	for k, v := range c.Headers {
		h.Set(k, v)
	}
	for k, vals := range c.DefaultHeaders {
		if strings.EqualFold(k, "Accept") {
			continue
		}
		if len(h.Values(k)) == 0 && len(vals) > 0 {
			h[k] = vals
		}
	}
	setDefaultHeader(h, "Sec-Fetch-Mode", "cors")
	setDefaultHeader(h, "Sec-Fetch-Dest", "empty")
	setDefaultHeader(h, "Sec-Fetch-Site", "same-origin")
	setDefaultHeader(h, "Cache-Control", "no-cache")
	setDefaultHeader(h, "Pragma", "no-cache")
	setDefaultHeader(h, "Accept", "*/*")
	return h
}

// GetRequestHeader constructs request headers by combining user Headers,
// derived browser DefaultHeaders, and CORS/fetch defaults without overwriting
// explicitly supplied values.
func (c *Config) GetRequestHeader() http.Header {
	if c.prepared {
		h := make(http.Header, len(c.baseHeaders)+4)
		for k, v := range c.baseHeaders {
			h[k] = v
		}
		return h
	}
	return c.buildBaseHeaders()
}

func setDefaultHeader(h http.Header, key, val string) {
	if h.Get(key) == "" {
		h.Set(key, val)
	}
}

func (c *Config) writeHeaderPayload(h http.Header, payload []byte, chunkSize Range) {
	key := c.uplinkDataKey
	if !c.prepared {
		key = c.GetNormalizedUplinkDataKey()
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	for i := 0; len(encoded) > 0; i++ {
		n := chunkSize.Rand()
		if len(encoded) < n {
			n = len(encoded)
		}
		h.Set(key+"-"+strconv.Itoa(i), encoded[:n])
		encoded = encoded[n:]
	}
}

func (c *Config) writeCookiePayload(req *http.Request, payload []byte, chunkSize Range) {
	key := c.uplinkDataKey
	if !c.prepared {
		key = c.GetNormalizedUplinkDataKey()
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	for i := 0; len(encoded) > 0; i++ {
		n := chunkSize.Rand()
		if len(encoded) < n {
			n = len(encoded)
		}
		req.AddCookie(&http.Cookie{Name: key + "_" + strconv.Itoa(i), Value: encoded[:n]})
		encoded = encoded[n:]
	}
}

func appendToPath(path, value string) string {
	if strings.HasSuffix(path, "/") {
		return path + value
	}
	return path + "/" + value
}

func appendQueryParam(rawQuery, escapedKey, val string) string {
	escVal := url.QueryEscape(val)
	if rawQuery == "" {
		return escapedKey + "=" + escVal
	}
	return rawQuery + "&" + escapedKey + "=" + escVal
}

// ApplyMetaToRequest attaches sessionID and seqStr to req according to the
// configured placements.
func (c *Config) ApplyMetaToRequest(req *http.Request, sessionID, seqStr string) {
	sessionPlacement := c.sessionPlacement
	seqPlacement := c.seqPlacement
	sessionKey := c.sessionKey
	sessionKeyEsc := c.sessionKeyEsc
	seqKey := c.seqKey
	seqKeyEsc := c.seqKeyEsc
	if !c.prepared {
		sessionPlacement = c.GetNormalizedSessionPlacement()
		seqPlacement = c.GetNormalizedSeqPlacement()
		sessionKey = c.GetNormalizedSessionKey()
		sessionKeyEsc = url.QueryEscape(sessionKey)
		seqKey = c.GetNormalizedSeqKey()
		seqKeyEsc = url.QueryEscape(seqKey)
	}

	if sessionID != "" {
		switch sessionPlacement {
		case PlacementPath:
			req.URL.Path = appendToPath(req.URL.Path, sessionID)
		case PlacementQuery:
			req.URL.RawQuery = appendQueryParam(req.URL.RawQuery, sessionKeyEsc, sessionID)
		case PlacementHeader:
			req.Header.Set(sessionKey, sessionID)
		case PlacementCookie:
			req.AddCookie(&http.Cookie{Name: sessionKey, Value: sessionID})
		}
	}

	if seqStr != "" {
		switch seqPlacement {
		case PlacementPath:
			req.URL.Path = appendToPath(req.URL.Path, seqStr)
		case PlacementQuery:
			req.URL.RawQuery = appendQueryParam(req.URL.RawQuery, seqKeyEsc, seqStr)
		case PlacementHeader:
			req.Header.Set(seqKey, seqStr)
		case PlacementCookie:
			req.AddCookie(&http.Cookie{Name: seqKey, Value: seqStr})
		}
	}
}

var grpcContentType = []string{"application/grpc"}

func (c *Config) paddingConfig(rawURL string, length int) XPaddingConfig {
	if c.prepared {
		return XPaddingConfig{
			Length: length,
			Placement: XPaddingPlacement{
				Placement: c.paddingPlacement,
				Key:       c.paddingKey,
				Header:    c.paddingHeader,
				RawURL:    rawURL,
			},
			Method: c.paddingMethod,
		}
	}
	return c.resolvePaddingConfig(rawURL, length)
}

func (c *Config) resolvePaddingConfig(rawURL string, length int) XPaddingConfig {
	cfg := XPaddingConfig{Length: length}
	if c.XPaddingObfsMode {
		placement := c.XPaddingPlacement
		if placement == "" || placement == PlacementAuto {
			placement = PlacementQueryInHeader
		}
		key := c.XPaddingKey
		if key == "" {
			key = "x_padding"
		}
		header := c.XPaddingHeader
		if header == "" {
			switch placement {
			case PlacementHeader:
				header = "X-Padding"
			case PlacementQueryInHeader:
				header = "Referer"
			}
		}
		method := PaddingMethod(c.XPaddingMethod)
		if method == "" {
			method = PaddingMethodRepeatX
		}
		cfg.Placement = XPaddingPlacement{
			Placement: placement,
			Key:       key,
			Header:    header,
			RawURL:    rawURL,
		}
		cfg.Method = method
	} else {
		cfg.Placement = XPaddingPlacement{
			Placement: PlacementQueryInHeader,
			Key:       "x_padding",
			Header:    "Referer",
			RawURL:    rawURL,
		}
	}
	return cfg
}

// FillStreamRequest populates headers, x-padding (before session metadata so
// Referer holds the base URL), sessionID, and gRPC Content-Type for stream-one
// and stream-up upload requests.
func (c *Config) FillStreamRequest(req *http.Request, sessionID string) error {
	req.Header = c.GetRequestHeader()
	padRange, err := c.paddingRange()
	if err != nil {
		return err
	}
	c.ApplyXPaddingToRequest(req, c.paddingConfig(c.requestBaseURL(), padRange.Rand()))
	c.ApplyMetaToRequest(req, sessionID, "")
	if req.Body != nil && !c.NoGRPCHeader {
		req.Header["Content-Type"] = grpcContentType
	}
	return nil
}

// FillDownloadRequest populates headers, x-padding, and sessionID for GET
// download requests in stream-up and packet-up modes.
func (c *Config) FillDownloadRequest(req *http.Request, sessionID string) error {
	return c.FillStreamRequest(req, sessionID)
}

// FillPacketRequest populates headers, uplink payload (body/header/cookie),
// x-padding (before session/seq metadata), and session/seq identifiers for a
// packet-up request.
func (c *Config) FillPacketRequest(req *http.Request, sessionID, seqStr string, data []byte) error {
	dataPlacement := c.uplinkPlacement
	if !c.prepared {
		dataPlacement = c.GetNormalizedUplinkDataPlacement()
	}

	req.Header = c.GetRequestHeader()
	switch dataPlacement {
	case PlacementBody, PlacementAuto:
		req.Body = io.NopCloser(bytes.NewReader(data))
		req.ContentLength = int64(len(data))
	case PlacementHeader:
		req.Body = nil
		req.ContentLength = 0
		chunkSize, err := c.chunkRange()
		if err != nil {
			return err
		}
		c.writeHeaderPayload(req.Header, data, chunkSize)
	case PlacementCookie:
		req.Body = nil
		req.ContentLength = 0
		chunkSize, err := c.chunkRange()
		if err != nil {
			return err
		}
		c.writeCookiePayload(req, data, chunkSize)
	default:
		return fmt.Errorf("xhttp: unsupported uplinkDataPlacement %q", dataPlacement)
	}

	padRange, err := c.paddingRange()
	if err != nil {
		return err
	}
	c.ApplyXPaddingToRequest(req, c.paddingConfig(c.requestBaseURL(), padRange.Rand()))
	c.ApplyMetaToRequest(req, sessionID, seqStr)
	return nil
}

const (
	maxSessionIDLength = 256
	minSessionKeyspace = 2 << 30
)

func roomSizeAtLeast(tableSize, minLen, maxLen int, limit int64) bool {
	base := big.NewInt(int64(tableSize))
	sum := new(big.Int)
	term := new(big.Int)
	limitBig := big.NewInt(limit)
	for k := minLen; k <= maxLen; k++ {
		term.Exp(base, big.NewInt(int64(k)), nil)
		sum.Add(sum, term)
		if sum.Cmp(limitBig) >= 0 {
			return true
		}
	}
	return false
}

func isSafeSessionIDChar(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '-' || b == '.' || b == '_' || b == '~'
}

var predefinedSessionTables = map[string]string{
	"ALPHABET": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"Alphabet": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
	"BASE36":   "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"Base62":   "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
	"HEX":      "0123456789ABCDEF",
	"alphabet": "abcdefghijklmnopqrstuvwxyz",
	"base36":   "0123456789abcdefghijklmnopqrstuvwxyz",
	"hex":      "0123456789abcdef",
	"number":   "0123456789",
}

// GetGenerateSessionID returns a session ID generator matching Xray's
// sessionIDTable / sessionIDLength rules.
func (c *Config) GetGenerateSessionID() (func() string, error) {
	table := c.SessionTable
	switch table {
	case "":
		return func() string {
			var b [16]byte
			_, _ = rand.Read(b[:])
			return hex.EncodeToString(b[:])
		}, nil
	case "uuid":
		return uuid.NewString, nil
	default:
		if pre, ok := predefinedSessionTables[table]; ok {
			table = pre
		}
		if len(table) == 0 {
			return nil, errors.New("xhttp: empty session table")
		}
		var seen [128]bool
		dedup := make([]byte, 0, len(table))
		for i := range len(table) {
			ch := table[i]
			if !isSafeSessionIDChar(ch) {
				return nil, errors.New("xhttp: session table must contain only unreserved ASCII characters (A-Za-z0-9-._~)")
			}
			if !seen[ch] {
				seen[ch] = true
				dedup = append(dedup, ch)
			}
		}
		table = string(dedup)
		lengthRange, err := ParseRange(c.SessionLength, "16-32")
		if err != nil {
			return nil, fmt.Errorf("xhttp: invalid session length: %w", err)
		}
		if lengthRange.Min <= 0 || lengthRange.Max > maxSessionIDLength {
			return nil, fmt.Errorf("xhttp: session length must be within 1-%d", maxSessionIDLength)
		}
		if !roomSizeAtLeast(len(table), lengthRange.Min, lengthRange.Max, minSessionKeyspace) {
			return nil, errors.New("xhttp: session table or length keyspace is too small")
		}
		return func() string {
			n := lengthRange.Rand()
			id := make([]byte, n)
			for i := range id {
				id[i] = table[randv2.IntN(len(table))]
			}
			return string(id)
		}, nil
	}
}
