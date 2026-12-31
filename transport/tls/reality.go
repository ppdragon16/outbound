// Modified from https://github.com/Reality/Xray-core/blob/fbc56b88da2808e3181add4935c143e319772c93/transport/internet/reality/reality.go

package tls

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pkg/logger"
	"github.com/daeuniverse/outbound/protocol"
	utls "github.com/refraction-networking/utls"

	"github.com/daeuniverse/outbound/common/ua"

	xtls "crypto/tls"

	"golang.org/x/net/http2"
)

var (
	Reality_Version_x byte = 1
	Reality_Version_y byte = 8
	Reality_Version_z byte = 10
)

// realityHelloAttempts bounds how many ClientHellos the dialer generates before
// it gives up on a fingerprint. A fingerprint only authenticates when its hello
// carries a TLS 1.3 key share, and uTLS's randomized parrots (fp=random,
// fp=randomized) offer one in only about 40% of handshakes: measured over 3000
// builds each with the pinned uTLS revision, HelloRandomized,
// HelloRandomizedALPN and HelloRandomizedNoALPN landed at 37.7%-41.5%, while
// Chrome, Firefox, Safari and iOS landed at 100%.
//
// A rebuild happens before anything is sent, costs about 0.035ms, and reuses
// the same underlay, so it is free compared with the dial itself. Three attempts
// left the randomized fingerprints failing 0.6^3 = 22% of the time; sixteen
// bring that to 0.03%. Fingerprints that never carry a key share (for example
// Android 11's OkHttp parrot or the pre-TLS1.3 360 parrots) still fail after a
// bounded number of local rebuilds with an error that names the fingerprint.
const realityHelloAttempts = 16

// realityBothShapesBackoff is how long a REALITY server that rejected both
// ClientHello shapes (post-quantum free and hybrid) is dialled with a single
// attempt before the second shape is probed again.
const realityBothShapesBackoff = 5 * time.Minute

// realitySealAuth seals the REALITY authentication payload into the ClientHello
// session ID and copies the ciphertext back into the raw ClientHello.
//
// REALITY always authenticates with AES-GCM keyed by the 32-byte REALITY auth
// key (AES-256-GCM): Xray (crypto.NewAesGcm) and sing-box through
// metacubex-utls both open the payload with AES-GCM no matter which cipher
// suites the ClientHello offers. Deriving the AEAD from the
// offered suites is therefore wrong: an earlier revision preferred
// ChaCha20-Poly1305 whenever the first recognized suite was not AES-GCM, which
// randomized fingerprints (fp=random, fp=randomized) hit on a fraction of
// dials. The server then cannot open the payload, falls back to the handshake
// target and the client reports "REALITY: processed invalid connection".
func realitySealAuth(hello *utls.PubClientHelloMsg, authKey []byte) error {
	block, err := aes.NewCipher(authKey)
	if err != nil {
		return fmt.Errorf("REALITY: build AES block: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("REALITY: build AES-GCM: %w", err)
	}
	aead.Seal(hello.SessionId[:0], hello.Random[20:], hello.SessionId[:16], hello.Raw)
	copy(hello.Raw[39:], hello.SessionId)
	return nil
}

// dropHybridKeyShare removes the post-quantum X25519MLKEM768 group from the
// ClientHello: both its key share entry and its supported_groups entry.
//
// REALITY encrypts its authentication payload into the ClientHello before the
// server chooses a key share, so the client has to keep the negotiated group
// deterministic: the payload is sealed with the classic X25519 key share, while
// a server that negotiates the hybrid X25519MLKEM768 group derives a different
// authentication key and treats the client as a probe. Post-quantum capable
// servers prefer that group as soon as the client advertises it (Go 1.24
// curvePreferences, Chrome 131+ parrots), which makes "chrome" fingerprints
// fail against them with "REALITY: processed invalid connection".
//
// Removing only the supported_groups entry is not enough: servers that validate
// key shares against the advertised groups reject the hello with
// "tls: illegal parameter". Removing both yields the pre-PQ Chrome hello shape
// that Xray's pinned uTLS fingerprints produce.
func stripHybridKeyShareExtensions(exts []utls.TLSExtension) bool {
	changed := false
	for _, ext := range exts {
		switch e := ext.(type) {
		case *utls.KeyShareExtension:
			kept := e.KeyShares[:0]
			for _, share := range e.KeyShares {
				if share.Group == utls.X25519MLKEM768 {
					changed = true
					continue
				}
				kept = append(kept, share)
			}
			e.KeyShares = kept
		case *utls.SupportedCurvesExtension:
			kept := e.Curves[:0]
			for _, curve := range e.Curves {
				if curve == utls.X25519MLKEM768 {
					changed = true
					continue
				}
				kept = append(kept, curve)
			}
			e.Curves = kept
		}
	}
	return changed
}

func realityECDHEKey(state *utls.PubClientHandshakeState) *ecdh.PrivateKey {
	if state == nil {
		return nil
	}
	if keyShareKeys := state.State13.KeyShareKeys; keyShareKeys != nil {
		if keyShareKeys.Ecdhe != nil {
			return keyShareKeys.Ecdhe
		}
		if keyShareKeys.MlkemEcdhe != nil {
			return keyShareKeys.MlkemEcdhe
		}
	}
	return state.State13.EcdheKey // nolint:staticcheck
}

type RealityUConn struct {
	*utls.UConn
	ServerName string
	AuthKey    []byte
	Verified   bool

	wrap       realityConnWrapper
	utlsConfig utls.Config
	sessionID  [32]byte
}

// NetConn returns the raw underlying connection, unwrapping any internal
// realityConnWrapper and FragmentConn so XTLS Vision can still splice directly
// onto *net.TCPConn and never fragments post-handshake inner ciphertext.
func (c *RealityUConn) NetConn() net.Conn {
	nc := c.UConn.NetConn()
	if w, ok := nc.(*realityConnWrapper); ok {
		nc = w.Conn
	}
	if fc, ok := nc.(*FragmentConn); ok {
		nc = fc.Conn
	}
	return nc
}

// realityConnWrapper lets BuildHandshakeState retries close a rejected uTLS
// conn (releasing its pooled ClientHello buffer) without closing the freshly
// dialed TCP underlay when detached is set.
type realityConnWrapper struct {
	net.Conn
	detached atomic.Bool
}

func (w *realityConnWrapper) Close() error {
	if w.detached.Load() {
		return nil
	}
	return w.Conn.Close()
}

func (w *realityConnWrapper) CloseWrite() error {
	return netproxy.ForwardCloseWrite(w.Conn)
}

// verifyConnection authenticates the REALITY server through the public uTLS
// callback: the server's certificate public key must HMAC to the embedded
// signature under the auth key. Port of the same-shape fix in the dae-next
// tree: reading utls.Conn's private peerCertificates field by reflect offset
// breaks silently whenever the struct layout changes, so use ConnectionState.
// An empty chain is rejected instead of panicking on certs[0], and the
// fallback to ordinary X.509 verification is retained.
// realityDeriveAuthKey computes the 32-byte REALITY authentication key via
// HKDF-SHA256(ikm=shared, salt=salt, info="REALITY") on the stack.
func realityDeriveAuthKey(shared, salt []byte) ([sha256.Size]byte, error) {
	var out [sha256.Size]byte
	if len(shared) != sha256.Size || len(salt) > sha256.BlockSize {
		return out, fmt.Errorf("REALITY: invalid HKDF input lengths (shared=%d salt=%d)", len(shared), len(salt))
	}
	var ipad [sha256.BlockSize + sha256.Size]byte
	var opad [sha256.BlockSize + sha256.Size]byte
	defer func() {
		clear(ipad[:])
		clear(opad[:])
	}()

	// Extract: PRK = HMAC-SHA256(key=salt, msg=shared)
	copy(ipad[:], salt)
	copy(opad[:], salt)
	for i := range sha256.BlockSize {
		ipad[i] ^= 0x36
		opad[i] ^= 0x5c
	}
	copy(ipad[sha256.BlockSize:], shared)
	inner := sha256.Sum256(ipad[:])
	copy(opad[sha256.BlockSize:], inner[:])
	prk := sha256.Sum256(opad[:])
	clear(inner[:])

	// Expand (single block): OKM = HMAC-SHA256(key=PRK, msg="REALITY"||0x01)
	clear(ipad[:sha256.BlockSize])
	clear(opad[:sha256.BlockSize])
	copy(ipad[:], prk[:])
	copy(opad[:], prk[:])
	clear(prk[:])
	for i := range sha256.BlockSize {
		ipad[i] ^= 0x36
		opad[i] ^= 0x5c
	}
	const info = "REALITY\x01"
	copy(ipad[sha256.BlockSize:], info)
	inner = sha256.Sum256(ipad[:sha256.BlockSize+len(info)])
	copy(opad[sha256.BlockSize:], inner[:])
	out = sha256.Sum256(opad[:])
	clear(inner[:])
	return out, nil
}

// realityVerifyHMACSHA512 reports whether sig equals HMAC-SHA512(key, msg)
// without heap allocations for standard REALITY key/public-key sizes.
func realityVerifyHMACSHA512(key, msg, sig []byte) bool {
	if len(key) > sha512.BlockSize || len(msg) > sha512.Size {
		h := hmac.New(sha512.New, key)
		h.Write(msg)
		var sum [sha512.Size]byte
		return hmac.Equal(h.Sum(sum[:0]), sig)
	}
	var ipad [sha512.BlockSize + sha512.Size]byte
	var opad [sha512.BlockSize + sha512.Size]byte
	defer func() {
		clear(ipad[:])
		clear(opad[:])
	}()
	copy(ipad[:], key)
	copy(opad[:], key)
	for i := range sha512.BlockSize {
		ipad[i] ^= 0x36
		opad[i] ^= 0x5c
	}
	copy(ipad[sha512.BlockSize:], msg)
	inner := sha512.Sum512(ipad[:sha512.BlockSize+len(msg)])
	copy(opad[sha512.BlockSize:], inner[:])
	mac := sha512.Sum512(opad[:])
	clear(inner[:])
	return hmac.Equal(mac[:], sig)
}

func (c *RealityUConn) verifyConnection(state utls.ConnectionState) error {
	certs := state.PeerCertificates
	if len(certs) == 0 {
		return errors.New("REALITY: server sent no certificates")
	}
	if pub, ok := certs[0].PublicKey.(ed25519.PublicKey); ok {
		if realityVerifyHMACSHA512(c.AuthKey, pub, certs[0].Signature) {
			c.Verified = true
			return nil
		}
	}
	opts := x509.VerifyOptions{
		DNSName:       c.ServerName,
		Intermediates: x509.NewCertPool(),
	}
	for _, cert := range certs[1:] {
		opts.Intermediates.AddCert(cert)
	}
	if _, err := certs[0].Verify(opts); err != nil {
		return err
	}
	return nil
}

type Reality struct {
	protocol.StatelessDialer

	serverName        string
	fingerprint       *utls.ClientHelloID
	shortId           [8]byte
	publicKey         *ecdh.PublicKey
	alpn              []string
	fragment          FragmentConfig
	spiderX           string
	spiderY           []int64
	hasHybridKeyShare bool

	// pqHybrid remembers whether this server authenticated with the
	// fingerprint's original ClientHello, which keeps the post-quantum
	// X25519MLKEM768 key share. Newest REALITY servers require that share and
	// answer as the real website when it is missing, while post-quantum aware
	// servers of the previous generation negotiate the hybrid group and then
	// derive a different REALITY authentication key, so both shapes exist in
	// the wild. The default shape is the pre-post-quantum one (see
	// dropHybridKeyShare); a failed handshake retries the other shape once.
	pqHybrid atomic.Bool
	// pqRetryAfter suppresses that second shape probe until this UNIX time once
	// both shapes failed, so a dead or blocked server is not dialled twice on
	// every single connection.
	pqRetryAfter atomic.Int64
}

func NewReality(s string, d netproxy.Dialer) (*Reality, error) {
	return NewRealityWithOption(s, d, nil)
}

// RealityConfig carries structured parameters for NewRealityFromConfig.
type RealityConfig struct {
	Host        string
	ServerName  string
	ALPN        []string
	ShortID     string
	PublicKey   string
	SpiderX     string
	Fingerprint string
}

// NewRealityFromConfig constructs a REALITY dialer directly from structured
// config without URL round-tripping.
func NewRealityFromConfig(cfg RealityConfig, d netproxy.Dialer, option *dialer.ExtraOption) (*Reality, error) {
	x := &Reality{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: d,
		},
		serverName: cfg.ServerName,
		alpn:       cfg.ALPN,
		spiderX:    cfg.SpiderX,
	}
	if cfg.ShortID != "" {
		// hex.Decode into a fixed-size array panics when the sid is longer
		// than the array, so decode into a fresh slice and bound it first.
		rawShortID, err := hex.DecodeString(cfg.ShortID)
		if err != nil || len(rawShortID) > len(x.shortId) {
			return nil, fmt.Errorf("invalid reality sid")
		}
		copy(x.shortId[:], rawShortID)
	}
	const x25519ScalarSize = 32
	rawPublicKey, err := base64.RawURLEncoding.DecodeString(cfg.PublicKey)
	if err != nil || len(rawPublicKey) != x25519ScalarSize {
		return nil, fmt.Errorf("invalid reality pbk")
	}
	x.publicKey, err = ecdh.X25519().NewPublicKey(rawPublicKey)
	if err != nil {
		return nil, fmt.Errorf("REALITY: publicKey == nil: %w", err)
	}
	fp := cfg.Fingerprint
	if fp == "" && option != nil && option.UtlsImitate != "" {
		fp = option.UtlsImitate
	}
	if x.serverName == "" {
		x.serverName = cfg.Host
	} else if strings.ToLower(x.serverName) == "nosni" { // If ServerName is set to "nosni", we set it empty.
		x.serverName = ""
	}
	x.fingerprint, err = nameToUtlsClientHelloID(fp)
	if err != nil {
		return nil, fmt.Errorf("failed to get fingerprint: %w", err)
	}
	pinned := PinRandomizedTLS13(*x.fingerprint)
	x.fingerprint = &pinned
	x.fragment, err = ParseFragmentConfig(true, option)
	if err != nil {
		return nil, fmt.Errorf("failed to parse fragment config: %w", err)
	}
	if x.fingerprint.Client == utls.HelloRandomized.Client ||
		x.fingerprint.Client == utls.HelloRandomizedALPN.Client ||
		x.fingerprint.Client == utls.HelloRandomizedNoALPN.Client {
		x.hasHybridKeyShare = true
	} else if spec, specErr := utls.UTLSIdToSpec(*x.fingerprint); specErr == nil {
		x.hasHybridKeyShare = stripHybridKeyShareExtensions(spec.Extensions)
	}

	if x.spiderX == "" {
		x.spiderX = "/"
	}
	if x.spiderX[0] != '/' {
		return nil, fmt.Errorf(`invalid "spiderX": %v`, x.spiderX)
	}
	x.spiderY = make([]int64, 10)
	tmpU, err := url.Parse(x.spiderX)
	if err != nil {
		return nil, fmt.Errorf(`invalid "spiderX": %w`, err)
	}
	q := tmpU.Query()
	parse := func(param string, index int) {
		if q.Get(param) != "" {
			s := strings.Split(q.Get(param), "-")
			if len(s) == 1 {
				x.spiderY[index], _ = strconv.ParseInt(s[0], 10, 64)
				x.spiderY[index+1], _ = strconv.ParseInt(s[0], 10, 64)
			} else {
				x.spiderY[index], _ = strconv.ParseInt(s[0], 10, 64)
				x.spiderY[index+1], _ = strconv.ParseInt(s[1], 10, 64)
			}
		}
		q.Del(param)
	}
	parse("p", 0) // padding
	parse("c", 2) // concurrency
	parse("t", 4) // times
	parse("i", 6) // interval
	parse("r", 8) // return
	tmpU.RawQuery = q.Encode()
	x.spiderX = tmpU.String()
	return x, nil
}

func NewRealityWithOption(s string, d netproxy.Dialer, option *dialer.ExtraOption) (*Reality, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("NewReality: %w", err)
	}
	query := u.Query()
	var alpn []string
	if alpnStr := query.Get("alpn"); alpnStr != "" {
		alpn = dialer.SplitCSV(alpnStr)
	}
	return NewRealityFromConfig(RealityConfig{
		Host:        u.Hostname(),
		ServerName:  query.Get("sni"),
		ALPN:        alpn,
		ShortID:     query.Get("sid"),
		PublicKey:   query.Get("pbk"),
		SpiderX:     query.Get("spx"),
		Fingerprint: query.Get("fp"),
	}, d, option)
}

func (x *Reality) DialContext(ctx context.Context, network, addr string) (c net.Conn, err error) {
	switch network {
	case "tcp":
		retryHybrid := false
		hybridHello := x.pqHybrid.Load()
	retryHandshake:
		retry := 0
		c, err = x.ParentDialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, fmt.Errorf("[REALITY]: dial to %s: %w", addr, err)
		}
		underlay := x.fragment.Wrap(c)
	retryHello:
		uConn := &RealityUConn{
			ServerName: x.serverName,
			wrap:       realityConnWrapper{Conn: underlay},
			utlsConfig: utls.Config{
				ServerName:             x.serverName,
				InsecureSkipVerify:     true,
				SessionTicketsDisabled: true,
			},
		}
		if len(x.alpn) > 0 {
			uConn.utlsConfig.NextProtos = x.alpn
		}
		uConn.utlsConfig.VerifyConnection = uConn.verifyConnection
		// The uTLS conn wraps the underlay directly, so each record leaves as
		// its own underlying write: that pacing is the camouflage contract of
		// this transport (a coalescer produced giant writes no browser emits,
		// and production filters blackholed exactly those flows).
		// (Revert of koutbound e3596a5, matching koutbound 131419a.)
		appliedCustom := false
		needCustom := (!hybridHello && x.hasHybridKeyShare) || len(x.alpn) > 0
		if needCustom {
			if spec, specErr := utls.UTLSIdToSpec(*x.fingerprint); specErr == nil {
				if !hybridHello {
					stripHybridKeyShareExtensions(spec.Extensions)
				}
				if len(x.alpn) > 0 {
					spec.Extensions = EnsureALPNExtension(spec.Extensions, x.alpn)
				}
				uConn.UConn = utls.UClient(&uConn.wrap, &uConn.utlsConfig, utls.HelloCustom)
				if err = uConn.ApplyPreset(&spec); err != nil {
					_ = uConn.Close()
					return nil, err
				}
				appliedCustom = true
			}
		}
		if !appliedCustom {
			uConn.UConn = utls.UClient(&uConn.wrap, &uConn.utlsConfig, *x.fingerprint)
		}
		{
			err = uConn.BuildHandshakeState()
			if err != nil {
				_ = uConn.Close()
				return nil, err
			}
			hello := uConn.HandshakeState.Hello
			if !appliedCustom {
				rebuilt := false
				if !hybridHello && stripHybridKeyShareExtensions(uConn.Extensions) {
					rebuilt = true
				}
				if len(x.alpn) > 0 {
					uConn.Extensions = EnsureALPNExtension(uConn.Extensions, x.alpn)
					rebuilt = true
				}
				if rebuilt {
					if err = uConn.BuildHandshakeState(); err != nil {
						_ = uConn.Close()
						return nil, err
					}
					hello = uConn.HandshakeState.Hello
				}
			}
			if len(hello.Raw) < 39+32 {
				_ = uConn.Close()
				return nil, fmt.Errorf("REALITY: ClientHello too short (%d bytes)", len(hello.Raw))
			}
			clear(uConn.sessionID[:])
			hello.SessionId = uConn.sessionID[:]
			copy(hello.Raw[39:], hello.SessionId) // the fixed location of `Session ID`
			hello.SessionId[0] = Reality_Version_x
			hello.SessionId[1] = Reality_Version_y
			hello.SessionId[2] = Reality_Version_z
			hello.SessionId[3] = 0 // reserved
			binary.BigEndian.PutUint32(hello.SessionId[4:], uint32(time.Now().Unix()))
			copy(hello.SessionId[8:], x.shortId[:])
			ecdheKey := realityECDHEKey(&uConn.HandshakeState)
			if ecdheKey == nil {
				if retry >= realityHelloAttempts {
					_ = uConn.Close()
					return nil, fmt.Errorf("REALITY: fingerprint %s %s does not provide a usable TLS 1.3 key share", x.fingerprint.Client, x.fingerprint.Version)
				}
				// Detach the TCP socket before closing uConn so uTLS recycles
				// its pooled ClientHello buffer without tearing down the
				// untouched TCP connection.
				uConn.wrap.detached.Store(true)
				_ = uConn.Close()
				retry++
				goto retryHello // rebuild the hello on the same TCP connection
			}
			uConn.AuthKey, _ = ecdheKey.ECDH(x.publicKey)
			if uConn.AuthKey == nil {
				_ = uConn.Close()
				return nil, errors.New("REALITY: SharedKey == nil")
			}
			derived, err := realityDeriveAuthKey(uConn.AuthKey, hello.Random[:20])
			if err != nil {
				_ = uConn.Close()
				return nil, err
			}
			copy(uConn.AuthKey, derived[:])
			clear(derived[:])
			if err := realitySealAuth(hello, uConn.AuthKey); err != nil {
				_ = uConn.Close()
				return nil, err
			}
		}
		if err := uConn.HandshakeContext(ctx); err != nil {
			// A timed-out or rejected handshake used to return without closing
			// anything: the underlay socket stayed open and the pooled
			// ClientHello buffer the uTLS fork keeps in HandshakeState never
			// went back to the pool (one class-sized buffer per failed check,
			// the largest single source of the 512B bucket's in-use growth).
			_ = uConn.Close()
			return nil, err
		}
		if !uConn.Verified {
			// The server answered as the real website instead of proving
			// itself, which means it rejected the REALITY authentication
			// payload. Retry once with the other ClientHello shape, because the
			// shape is what differs between server generations, then give up and
			// act as cover traffic.
			if !retryHybrid && x.hasHybridKeyShare && (hybridHello || time.Now().Unix() >= x.pqRetryAfter.Load()) {
				retryHybrid = true
				hybridHello = !hybridHello
				// Close through the uTLS conn, not just the underlay: the
				// abandoned uConn also holds the pooled ClientHello buffer.
				_ = uConn.Close()
				// retryHandshake sits before the dial in this tree, so the
				// retry dials a fresh underlay; the close above prevents the
				// old one from leaking.
				goto retryHandshake
			}
			x.pqRetryAfter.Store(time.Now().Add(realityBothShapesBackoff).Unix())
			// Trigger spider.
			go func() {
				// This goroutine lives as long as the process and nothing else
				// owns it, so an unhandled panic here would take the whole
				// process down; contain it and report it instead.
				// (Port of olicesx/outbound 0f24c13.)
				defer func() {
					if r := recover(); r != nil {
						logger.ErrorKV("REALITY: panic in spider goroutine",
							"server_name", uConn.ServerName,
							"panic", fmt.Sprint(r),
							"stack", string(debug.Stack()),
						)
					}
				}()
				client := &http.Client{
					Timeout: 10 * time.Second,
					Transport: &http2.Transport{
						DialTLSContext: func(ctx context.Context, network, addr string, cfg *xtls.Config) (net.Conn, error) {
							return uConn, nil
						},
					},
				}
				defer func() {
					client.CloseIdleConnections()
					_ = uConn.Close()
				}()
				prefix := []byte("https://" + uConn.ServerName)
				paths, firstPath := spiderPathsFor(uConn.ServerName, x.spiderX)
				firstURL := string(prefix) + firstPath
				get := func(first bool) {
					// The !first requests each run on their own goroutine and
					// outlive the handshake, so a panic here would take the
					// whole process down; contain it and report it instead.
					// (Port of olicesx/outbound 0f24c13.)
					defer func() {
						if r := recover(); r != nil {
							logger.ErrorKV("REALITY: panic in spider request",
								"server_name", uConn.ServerName,
								"panic", fmt.Sprint(r),
								"stack", string(debug.Stack()),
							)
						}
					}()
					var (
						req  *http.Request
						resp *http.Response
						err  error
						body []byte
					)
					if first {
						req, err = http.NewRequest("GET", firstURL, nil)
					} else {
						req, err = http.NewRequest("GET", string(prefix)+spiderNextPath(paths), nil)
					}
					if err != nil {
						return
					}
					// Keep the spider request consistent with the impersonated
					// fingerprint: a Chrome ClientHello with a non-browser UA
					// (the old "Chrome" literal) is trivially linkable.
					ua.ApplyTo(req.Header, x.fingerprint)
					times := 1
					if !first {
						times = int(randBetween(x.spiderY[4], x.spiderY[5]))
					}
					for j := 0; j < times; j++ {
						if !first && j == 0 {
							req.Header.Set("Referer", firstURL)
						}
						req.AddCookie(&http.Cookie{Name: "padding", Value: strings.Repeat("0", int(randBetween(x.spiderY[0], x.spiderY[1])))})
						if resp, err = client.Do(req); err != nil {
							break
						}
						req.Header.Set("Referer", req.URL.String())
						body, err = io.ReadAll(io.LimitReader(resp.Body, 4<<20))
						_ = resp.Body.Close()
						if err != nil {
							break
						}
						req.URL.Path = spiderHarvest(paths, prefix, body)
						if !first {
							time.Sleep(time.Duration(randBetween(x.spiderY[6], x.spiderY[7])) * time.Millisecond) // interval
						}
					}
				}
				get(true)
				concurrency := int(randBetween(x.spiderY[2], x.spiderY[3]))
				var wg sync.WaitGroup
				for range concurrency {
					wg.Add(1)
					go func() {
						defer wg.Done()
						get(false)
					}()
				}
				wg.Wait()
			}()
			if delay := time.Duration(randBetween(x.spiderY[8], x.spiderY[9])) * time.Millisecond; delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					timer.Stop()
				case <-timer.C:
				}
			}
			return nil, errors.New("REALITY: processed invalid connection")
		}
		x.pqHybrid.Store(hybridHello)
		x.pqRetryAfter.Store(0)
		return uConn, nil

	case "udp":
		return nil, fmt.Errorf("%w: Reality+udp", netproxy.UnsupportedTunnelTypeError)
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}

}

func (x *Reality) ListenPacket(ctx context.Context, address string) (net.PacketConn, error) {
	return nil, fmt.Errorf("%w: Reality does not support UDP", netproxy.UnsupportedTunnelTypeError)
}

var (
	href = regexp.MustCompile(`href="([/h].*?)"`)
	dot  = []byte(".")
)

var maps struct {
	sync.Mutex
	maps map[string]map[string]bool
}

// spiderPathsFor returns serverName's harvested path set, creating and seeding
// it with spiderX on first use, together with the first request path. The maps
// lock is taken and released inside, by defer: the recover that contains a
// panic in a spider goroutine sits outside this critical section, so an unlock
// skipped by a panic would outlive the recovered panic and wedge every later
// spider access. (Port of olicesx/outbound 2f4eba2.)
func spiderPathsFor(serverName, spiderX string) (map[string]bool, string) {
	maps.Lock()
	defer maps.Unlock()
	if maps.maps == nil {
		maps.maps = make(map[string]map[string]bool)
	}
	paths := maps.maps[serverName]
	if paths == nil {
		paths = make(map[string]bool)
		paths[spiderX] = true
		maps.maps[serverName] = paths
	}
	return paths, getPathLocked(paths)
}

// spiderNextPath returns the next request path from the path set. The harvest
// goroutines write that map, so the read runs under the maps lock, released by
// defer for the panic-safety reason above.
func spiderNextPath(paths map[string]bool) string {
	maps.Lock()
	defer maps.Unlock()
	return getPathLocked(paths)
}

// spiderHarvest merges the hrefs of one backdrop body into the path set and
// returns the next request path. The merge and the path pick run under the maps
// lock, released by defer for the panic-safety reason above.
func spiderHarvest(paths map[string]bool, prefix, body []byte) string {
	maps.Lock()
	defer maps.Unlock()
	for _, m := range href.FindAllSubmatch(body, -1) {
		m[1] = bytes.TrimPrefix(m[1], prefix)
		if !bytes.Contains(m[1], dot) {
			paths[string(m[1])] = true
		}
	}
	return getPathLocked(paths)
}

func getPathLocked(paths map[string]bool) string {
	stopAt := int(randBetween(0, int64(len(paths)-1)))
	i := 0
	for s := range paths {
		if i == stopAt {
			return s
		}
		i++
	}
	return "/"
}

func randBetween(left int64, right int64) int64 {
	if left >= right {
		return left
	}
	return left + int64(rand.Uint64N(uint64(right)-uint64(left)))
}
