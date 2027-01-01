package wireguard

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	amneziaMaxJc          = 128
	amneziaMaxJunkSize    = 1280
	amneziaMaxHandshakeS  = 1132
	amneziaMaxTransportS4 = 32
	amneziaMaxCPSBytes    = 1000
	amneziaMaxCPSPacket   = 1400
)

// HeaderRange represents a single AmneziaWG message type ID or inclusive range ("min-max").
type HeaderRange struct {
	Min uint32
	Max uint32
}

// ParseHeaderRange parses either a single uint32 ("12345") or a range ("100-200").
func ParseHeaderRange(s string) (HeaderRange, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return HeaderRange{}, nil
	}
	if loStr, hiStr, ok := strings.Cut(s, "-"); ok {
		lo, err := strconv.ParseUint(strings.TrimSpace(loStr), 10, 32)
		if err != nil {
			return HeaderRange{}, fmt.Errorf("invalid header range start %q: %w", loStr, err)
		}
		hi, err := strconv.ParseUint(strings.TrimSpace(hiStr), 10, 32)
		if err != nil {
			return HeaderRange{}, fmt.Errorf("invalid header range end %q: %w", hiStr, err)
		}
		if lo == 0 {
			return HeaderRange{}, fmt.Errorf("invalid header range %q: header value must be >= 1", s)
		}
		if lo > hi {
			return HeaderRange{}, fmt.Errorf("invalid header range %q: min > max", s)
		}
		return HeaderRange{Min: uint32(lo), Max: uint32(hi)}, nil
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return HeaderRange{}, fmt.Errorf("invalid header value %q: %w", s, err)
	}
	if v == 0 {
		return HeaderRange{}, fmt.Errorf("invalid header value %q: must be >= 1", s)
	}
	return HeaderRange{Min: uint32(v), Max: uint32(v)}, nil
}

func (r HeaderRange) IsZero() bool { return r.Min == 0 && r.Max == 0 }

func (r HeaderRange) Contains(v uint32) bool {
	return v >= r.Min && v <= r.Max
}

func (r HeaderRange) Overlaps(other HeaderRange) bool {
	return r.Min <= other.Max && other.Min <= r.Max
}

func (r HeaderRange) Pick() uint32 {
	if r.Min == r.Max {
		return r.Min
	}
	span := uint64(r.Max) - uint64(r.Min) + 1
	return r.Min + uint32(mrand.Uint64N(span))
}

func (r HeaderRange) String() string {
	if r.Min == r.Max {
		return strconv.FormatUint(uint64(r.Min), 10)
	}
	return strconv.FormatUint(uint64(r.Min), 10) + "-" + strconv.FormatUint(uint64(r.Max), 10)
}

type cpsKind uint8

const (
	cpsBytes cpsKind = iota
	cpsTimestamp
	cpsCounter
	cpsRandomBytes
	cpsRandomChars
	cpsRandomDigits
)

type cpsToken struct {
	kind cpsKind
	data []byte
	n    int
}

// AmneziaConfig holds AmneziaWG v1/v1.5/v2 obfuscation parameters.
type AmneziaConfig struct {
	Jc   int
	Jmin int
	Jmax int
	S1   int
	S2   int
	S3   int
	S4   int
	H1   HeaderRange
	H2   HeaderRange
	H3   HeaderRange
	H4   HeaderRange
	I1   string
	I2   string
	I3   string
	I4   string
	I5   string

	compiled   bool
	cpsPackets [5][]cpsToken
	counter    *atomic.Uint32
}

// IsEnabled reports whether any AmneziaWG parameter is configured.
func (a *AmneziaConfig) IsEnabled() bool {
	if a == nil {
		return false
	}
	return a.Jc != 0 || a.Jmin != 0 || a.Jmax != 0 ||
		a.S1 != 0 || a.S2 != 0 || a.S3 != 0 || a.S4 != 0 ||
		!a.H1.IsZero() || !a.H2.IsZero() || !a.H3.IsZero() || !a.H4.IsZero() ||
		a.I1 != "" || a.I2 != "" || a.I3 != "" || a.I4 != "" || a.I5 != ""
}

// Validate normalizes defaults for H1..H4 and validates all AmneziaWG bounds.
func (a *AmneziaConfig) Validate() error {
	if !a.IsEnabled() {
		return nil
	}
	if a.Jc < 0 || a.Jc > amneziaMaxJc {
		return fmt.Errorf("amneziawg: jc=%d out of range [0,%d]", a.Jc, amneziaMaxJc)
	}
	if a.Jmin < 0 || a.Jmax < 0 || a.Jmin > a.Jmax || a.Jmax > amneziaMaxJunkSize {
		return fmt.Errorf("amneziawg: invalid jmin=%d jmax=%d (want 0 <= jmin <= jmax <= %d)", a.Jmin, a.Jmax, amneziaMaxJunkSize)
	}
	if a.Jc > 0 && a.Jmax == 0 {
		return errors.New("amneziawg: jmax must be > 0 when jc > 0")
	}
	for name, val := range map[string]int{"s1": a.S1, "s2": a.S2, "s3": a.S3} {
		if val < 0 || val > amneziaMaxHandshakeS {
			return fmt.Errorf("amneziawg: %s=%d out of range [0,%d]", name, val, amneziaMaxHandshakeS)
		}
	}
	if a.S4 < 0 || a.S4 > amneziaMaxTransportS4 {
		return fmt.Errorf("amneziawg: s4=%d out of range [0,%d]", a.S4, amneziaMaxTransportS4)
	}
	if (a.S1 > 0 || a.S2 > 0) && a.S1+msgInitiationSize == a.S2+msgResponseSize {
		return fmt.Errorf("amneziawg: s1+148 (%d) must not equal s2+92 (%d)", a.S1+msgInitiationSize, a.S2+msgResponseSize)
	}
	if (a.S1 > 0 || a.S3 > 0) && a.S1+msgInitiationSize == a.S3+msgCookieReplySize {
		return fmt.Errorf("amneziawg: s1+148 (%d) must not equal s3+64 (%d)", a.S1+msgInitiationSize, a.S3+msgCookieReplySize)
	}
	if (a.S2 > 0 || a.S3 > 0) && a.S2+msgResponseSize == a.S3+msgCookieReplySize {
		return fmt.Errorf("amneziawg: s2+92 (%d) must not equal s3+64 (%d)", a.S2+msgResponseSize, a.S3+msgCookieReplySize)
	}

	if a.H1.IsZero() {
		a.H1 = HeaderRange{Min: uint32(msgTypeInitiation), Max: uint32(msgTypeInitiation)}
	}
	if a.H2.IsZero() {
		a.H2 = HeaderRange{Min: uint32(msgTypeResponse), Max: uint32(msgTypeResponse)}
	}
	if a.H3.IsZero() {
		a.H3 = HeaderRange{Min: uint32(msgTypeCookieReply), Max: uint32(msgTypeCookieReply)}
	}
	if a.H4.IsZero() {
		a.H4 = HeaderRange{Min: uint32(msgTypeTransport), Max: uint32(msgTypeTransport)}
	}
	ranges := [4]HeaderRange{a.H1, a.H2, a.H3, a.H4}
	for i := range ranges {
		if ranges[i].Min > ranges[i].Max {
			return fmt.Errorf("amneziawg: H%d min > max (%s)", i+1, ranges[i])
		}
		for j := i + 1; j < len(ranges); j++ {
			if ranges[i].Overlaps(ranges[j]) {
				return fmt.Errorf("amneziawg: H%d (%s) overlaps H%d (%s)", i+1, ranges[i], j+1, ranges[j])
			}
		}
	}

	rawI := [5]string{a.I1, a.I2, a.I3, a.I4, a.I5}
	for i, s := range rawI {
		if strings.TrimSpace(s) == "" {
			continue
		}
		toks, err := parseCPS(s)
		if err != nil {
			return fmt.Errorf("amneziawg: invalid I%d: %w", i+1, err)
		}
		a.cpsPackets[i] = toks
	}
	a.compiled = true
	if a.counter == nil {
		a.counter = &atomic.Uint32{}
	}
	return nil
}

func parseCPS(s string) ([]cpsToken, error) {
	var tokens []cpsToken
	totalMax := 0
	rem := strings.TrimSpace(s)
	for len(rem) > 0 {
		rem = strings.TrimLeft(rem, " \t")
		if len(rem) == 0 {
			break
		}
		if rem[0] != '<' {
			return nil, fmt.Errorf("expected '<' at %q", rem)
		}
		end := strings.IndexByte(rem, '>')
		if end < 0 {
			return nil, fmt.Errorf("unterminated tag in %q", rem)
		}
		inner := strings.TrimSpace(rem[1:end])
		rem = rem[end+1:]
		tag, arg := inner, ""
		if idx := strings.IndexAny(inner, " \t"); idx >= 0 {
			tag = inner[:idx]
			arg = strings.TrimSpace(inner[idx+1:])
		}
		switch tag {
		case "b":
			hexStr := strings.TrimPrefix(strings.TrimPrefix(arg, "0x"), "0X")
			if hexStr == "" || len(hexStr)%2 != 0 {
				return nil, fmt.Errorf("invalid hex bytes %q", arg)
			}
			b, err := hex.DecodeString(hexStr)
			if err != nil {
				return nil, fmt.Errorf("decode hex bytes %q: %w", arg, err)
			}
			totalMax += len(b)
			tokens = append(tokens, cpsToken{kind: cpsBytes, data: b})
		case "t":
			if arg != "" {
				return nil, fmt.Errorf("unexpected argument %q for <t>", arg)
			}
			totalMax += 4
			tokens = append(tokens, cpsToken{kind: cpsTimestamp})
		case "c":
			if arg != "" {
				return nil, fmt.Errorf("unexpected argument %q for <c>", arg)
			}
			totalMax += 4
			tokens = append(tokens, cpsToken{kind: cpsCounter})
		case "r", "rc", "rd":
			n, err := strconv.Atoi(arg)
			if err != nil || n < 1 || n > amneziaMaxCPSBytes {
				return nil, fmt.Errorf("invalid length %q for <%s>", arg, tag)
			}
			totalMax += n
			var kind cpsKind
			switch tag {
			case "r":
				kind = cpsRandomBytes
			case "rc":
				kind = cpsRandomChars
			case "rd":
				kind = cpsRandomDigits
			}
			tokens = append(tokens, cpsToken{kind: kind, n: n})
		default:
			return nil, fmt.Errorf("unknown CPS tag <%s>", tag)
		}
		if totalMax > amneziaMaxCPSPacket {
			return nil, fmt.Errorf("CPS packet exceeds max size %d bytes", amneziaMaxCPSPacket)
		}
	}
	return tokens, nil
}

const (
	cpsAlpha  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	cpsDigits = "0123456789"
)

func (a *AmneziaConfig) renderCPS(tokens []cpsToken) []byte {
	var out []byte
	for _, tok := range tokens {
		switch tok.kind {
		case cpsBytes:
			out = append(out, tok.data...)
		case cpsTimestamp:
			var ts [4]byte
			binary.BigEndian.PutUint32(ts[:], uint32(time.Now().Unix()))
			out = append(out, ts[:]...)
		case cpsCounter:
			var cnt [4]byte
			var v uint32
			if a.counter != nil {
				v = a.counter.Add(1)
			}
			binary.BigEndian.PutUint32(cnt[:], v)
			out = append(out, cnt[:]...)
		case cpsRandomBytes:
			off := len(out)
			out = growSlice(out, tok.n)
			_, _ = rand.Read(out[off:])
		case cpsRandomChars:
			off := len(out)
			out = growSlice(out, tok.n)
			for i := off; i < len(out); i++ {
				out[i] = cpsAlpha[mrand.IntN(len(cpsAlpha))]
			}
		case cpsRandomDigits:
			off := len(out)
			out = growSlice(out, tok.n)
			for i := off; i < len(out); i++ {
				out[i] = cpsDigits[mrand.IntN(len(cpsDigits))]
			}
		}
	}
	return out
}

func growSlice(b []byte, n int) []byte {
	if cap(b)-len(b) >= n {
		return b[:len(b)+n]
	}
	nb := make([]byte, len(b)+n)
	copy(nb, b)
	return nb
}

// SendPreHandshake emits non-empty I1..I5 CPS packets followed by Jc random junk packets.
func (a *AmneziaConfig) SendPreHandshake(send func(pkt []byte) error) error {
	if !a.IsEnabled() {
		return nil
	}
	if !a.compiled {
		if err := a.Validate(); err != nil {
			return err
		}
	}
	for i := range a.cpsPackets {
		if len(a.cpsPackets[i]) == 0 {
			continue
		}
		pkt := a.renderCPS(a.cpsPackets[i])
		if err := send(pkt); err != nil {
			return err
		}
	}
	if a.Jc > 0 {
		var buf [amneziaMaxJunkSize]byte
		span := uint64(a.Jmax - a.Jmin + 1)
		for range a.Jc {
			size := a.Jmin
			if span > 1 {
				size += int(mrand.Uint64N(span))
			}
			if size > 0 {
				_, _ = rand.Read(buf[:size])
			}
			if err := send(buf[:size]); err != nil {
				return err
			}
		}
	}
	return nil
}

func (a *AmneziaConfig) pickHeader(msgType uint8) uint32 {
	if !a.IsEnabled() {
		return uint32(msgType)
	}
	switch msgType {
	case msgTypeInitiation:
		return a.H1.Pick()
	case msgTypeResponse:
		return a.H2.Pick()
	case msgTypeCookieReply:
		return a.H3.Pick()
	case msgTypeTransport:
		return a.H4.Pick()
	default:
		return uint32(msgType)
	}
}

func (a *AmneziaConfig) paddingFor(msgType uint8) int {
	if !a.IsEnabled() {
		return 0
	}
	switch msgType {
	case msgTypeInitiation:
		return a.S1
	case msgTypeResponse:
		return a.S2
	case msgTypeCookieReply:
		return a.S3
	case msgTypeTransport:
		return a.S4
	default:
		return 0
	}
}

// wrapOutgoing prepends S_k random padding bytes for msgType when AmneziaWG is enabled.
func (a *AmneziaConfig) wrapOutgoing(msgType uint8, payload []byte) []byte {
	pad := a.paddingFor(msgType)
	if pad == 0 {
		return payload
	}
	out := make([]byte, pad+len(payload))
	_, _ = rand.Read(out[:pad])
	copy(out[pad:], payload)
	return out
}

// usesStandardHeaders reports whether WireGuard standard type headers (1..4)
// are in use, allowing WARP reserved bytes [1:4] without clobbering custom H1..H4.
func (a *AmneziaConfig) usesStandardHeaders() bool {
	if !a.IsEnabled() {
		return true
	}
	return a.H1.Min == uint32(msgTypeInitiation) && a.H1.Max == uint32(msgTypeInitiation) &&
		a.H2.Min == uint32(msgTypeResponse) && a.H2.Max == uint32(msgTypeResponse) &&
		a.H3.Min == uint32(msgTypeCookieReply) && a.H3.Max == uint32(msgTypeCookieReply) &&
		a.H4.Min == uint32(msgTypeTransport) && a.H4.Max == uint32(msgTypeTransport)
}

// classifyTransportFallback checks whether raw can be interpreted as a transport
// packet when an AmneziaWG control packet handler rejected it (e.g. overlapping sizes).
func (a *AmneziaConfig) classifyTransportFallback(raw []byte) ([]byte, bool) {
	if !a.IsEnabled() || len(raw) < a.S4+msgTransportMinSize {
		return nil, false
	}
	hdr := binary.LittleEndian.Uint32(raw[a.S4 : a.S4+4])
	if a.H4.Contains(hdr) {
		return raw[a.S4:], true
	}
	return nil, false
}

// ClassifyPacket identifies an inbound WireGuard or AmneziaWG packet.
// In standard WireGuard mode, it clears bytes [1:4] in-place to strip WARP reserved bytes.
func (a *AmneziaConfig) ClassifyPacket(raw []byte) (msgType uint8, payload []byte, ok bool) {
	if !a.IsEnabled() {
		if len(raw) < 4 {
			return 0, nil, false
		}
		clear(raw[1:4])
		t := binary.LittleEndian.Uint32(raw[:4])
		switch t {
		case uint32(msgTypeInitiation):
			if len(raw) == msgInitiationSize {
				return msgTypeInitiation, raw, true
			}
		case uint32(msgTypeResponse):
			if len(raw) == msgResponseSize {
				return msgTypeResponse, raw, true
			}
		case uint32(msgTypeCookieReply):
			if len(raw) == msgCookieReplySize {
				return msgTypeCookieReply, raw, true
			}
		case uint32(msgTypeTransport):
			if len(raw) >= msgTransportMinSize {
				return msgTypeTransport, raw, true
			}
		}
		return 0, nil, false
	}

	// AmneziaWG classification in strict order: Init -> Response -> Cookie -> Transport.
	if len(raw) == a.S1+msgInitiationSize {
		hdr := binary.LittleEndian.Uint32(raw[a.S1 : a.S1+4])
		if a.H1.Contains(hdr) {
			return msgTypeInitiation, raw[a.S1:], true
		}
	}
	if len(raw) == a.S2+msgResponseSize {
		hdr := binary.LittleEndian.Uint32(raw[a.S2 : a.S2+4])
		if a.H2.Contains(hdr) {
			return msgTypeResponse, raw[a.S2:], true
		}
	}
	if len(raw) == a.S3+msgCookieReplySize {
		hdr := binary.LittleEndian.Uint32(raw[a.S3 : a.S3+4])
		if a.H3.Contains(hdr) {
			return msgTypeCookieReply, raw[a.S3:], true
		}
	}
	if len(raw) >= a.S4+msgTransportMinSize {
		hdr := binary.LittleEndian.Uint32(raw[a.S4 : a.S4+4])
		if a.H4.Contains(hdr) {
			return msgTypeTransport, raw[a.S4:], true
		}
	}
	return 0, nil, false
}
