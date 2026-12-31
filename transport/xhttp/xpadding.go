package xhttp

import (
	"math"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/http2/hpack"
)

type PaddingMethod string

const (
	PaddingMethodRepeatX  PaddingMethod = "repeat-x"
	PaddingMethodTokenish PaddingMethod = "tokenish"
)

const (
	charsetBase62               = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	avgHuffmanBytesPerCharB62   = 0.8
	paddingValidationTolerance  = 2
	preallocRepeatXMaxLen       = 4096
	tokenishMaxAdjustIterations = 150
)

// repeatXTable enables zero-allocation repeat-x padding slices for lengths up
// to 4096 bytes.
var repeatXTable = strings.Repeat("X", preallocRepeatXMaxLen)

// XPaddingPlacement describes where and under which key/header x-padding is placed.
type XPaddingPlacement struct {
	Placement string
	Key       string
	Header    string
	RawURL    string
}

// XPaddingConfig describes one generated x-padding value.
type XPaddingConfig struct {
	Length    int
	Placement XPaddingPlacement
	Method    PaddingMethod
}

// GenerateTokenishPaddingBase62 generates a random base62 token whose HPACK/QPACK
// Huffman-encoded length is within paddingValidationTolerance of targetHuffmanBytes.
func GenerateTokenishPaddingBase62(targetHuffmanBytes int) string {
	n := max(int(math.Ceil(float64(targetHuffmanBytes)/avgHuffmanBytesPerCharB62)), 1)
	buf := make([]byte, n, n+32)
	for i := range n {
		buf[i] = charsetBase62[rand.IntN(len(charsetBase62))]
	}
	adjust := byte('X')
	for range tokenishMaxAdjustIterations {
		cur := int(hpack.HuffmanEncodeLength(string(buf)))
		diff := cur - targetHuffmanBytes
		if diff < 0 {
			diff = -diff
		}
		if diff <= paddingValidationTolerance {
			return string(buf)
		}
		if cur < targetHuffmanBytes {
			buf = append(buf, adjust)
			if adjust == 'X' {
				adjust = 'Z'
			} else {
				adjust = 'X'
			}
		} else {
			if len(buf) <= 1 {
				return string(buf)
			}
			buf = buf[:len(buf)-1]
		}
	}
	return string(buf)
}

// GeneratePadding generates x-padding using method and length.
// For PaddingMethodRepeatX (and default) with length <= 4096, this allocates 0 bytes.
func GeneratePadding(method PaddingMethod, length int) string {
	if length <= 0 {
		return ""
	}
	if method == PaddingMethodTokenish {
		if v := GenerateTokenishPaddingBase62(length); v != "" {
			return v
		}
	}
	if length <= len(repeatXTable) {
		return repeatXTable[:length]
	}
	return strings.Repeat("X", length)
}

// ApplyXPaddingToRequest attaches generated x-padding to req.
func (c *Config) ApplyXPaddingToRequest(req *http.Request, cfg XPaddingConfig) {
	if req == nil || cfg.Length <= 0 {
		return
	}
	p := cfg.Placement
	switch p.Placement {
	case PlacementHeader:
		if p.Header == "" {
			return
		}
	case PlacementQueryInHeader:
		if p.Header == "" || p.Key == "" || p.RawURL == "" {
			return
		}
	case PlacementCookie:
		if p.Key == "" {
			return
		}
	case PlacementQuery:
		if req.URL == nil || p.Key == "" {
			return
		}
	default:
		return
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	padVal := GeneratePadding(cfg.Method, cfg.Length)
	if padVal == "" {
		return
	}
	switch p.Placement {
	case PlacementHeader:
		req.Header.Set(p.Header, padVal)
	case PlacementQueryInHeader:
		if c != nil && c.prepared && p.RawURL == c.baseURL {
			req.Header.Set(p.Header, p.RawURL+"?"+p.Key+"="+padVal)
			return
		}
		u, err := url.Parse(p.RawURL)
		if err != nil || u == nil {
			return
		}
		u.RawQuery = p.Key + "=" + padVal
		req.Header.Set(p.Header, u.String())
	case PlacementCookie:
		req.AddCookie(&http.Cookie{Name: p.Key, Value: padVal, Path: "/"})
	case PlacementQuery:
		q := req.URL.Query()
		q.Set(p.Key, padVal)
		req.URL.RawQuery = q.Encode()
	}
}
