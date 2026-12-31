package tls

import (
	"fmt"
	"net"
	"net/http"
	"strings"

	utls "github.com/refraction-networking/utls"

	"github.com/daeuniverse/outbound/common/ua"
)

var clientHelloIDMap = map[string]*utls.ClientHelloID{
	"random":             &utls.HelloRandomized,
	"randomized":         &utls.HelloRandomized,
	"randomizedalpn":     &utls.HelloRandomizedALPN,
	"randomizednoalpn":   &utls.HelloRandomizedNoALPN,
	"firefox":            &utls.HelloFirefox_Auto,
	"firefox_auto":       &utls.HelloFirefox_Auto,
	"firefox_55":         &utls.HelloFirefox_55,
	"firefox_56":         &utls.HelloFirefox_56,
	"firefox_63":         &utls.HelloFirefox_63,
	"firefox_65":         &utls.HelloFirefox_65,
	"firefox_99":         &utls.HelloFirefox_99,
	"firefox_102":        &utls.HelloFirefox_102,
	"firefox_105":        &utls.HelloFirefox_105,
	"firefox_120":        &utls.HelloFirefox_120,
	"chrome":             &utls.HelloChrome_Auto,
	"chrome_auto":        &utls.HelloChrome_Auto,
	"chrome_58":          &utls.HelloChrome_58,
	"chrome_62":          &utls.HelloChrome_62,
	"chrome_70":          &utls.HelloChrome_70,
	"chrome_72":          &utls.HelloChrome_72,
	"chrome_83":          &utls.HelloChrome_83,
	"chrome_87":          &utls.HelloChrome_87,
	"chrome_96":          &utls.HelloChrome_96,
	"chrome_100":         &utls.HelloChrome_100,
	"chrome_102":         &utls.HelloChrome_102,
	"chrome_106_shuffle": &utls.HelloChrome_106_Shuffle,
	"chrome_120":         &utls.HelloChrome_120,
	"chrome_131":         &utls.HelloChrome_131,
	"chrome_133":         &utls.HelloChrome_133,
	"ios":                &utls.HelloIOS_Auto,
	"ios_auto":           &utls.HelloIOS_Auto,
	"ios_11_1":           &utls.HelloIOS_11_1,
	"ios_12_1":           &utls.HelloIOS_12_1,
	"ios_13":             &utls.HelloIOS_13,
	"ios_14":             &utls.HelloIOS_14,
	"android":            &utls.HelloAndroid_11_OkHttp,
	"android_11_okhttp":  &utls.HelloAndroid_11_OkHttp,
	"edge":               &utls.HelloEdge_Auto,
	"edge_auto":          &utls.HelloEdge_Auto,
	"edge_85":            &utls.HelloEdge_85,
	"edge_106":           &utls.HelloEdge_106,
	"safari":             &utls.HelloSafari_Auto,
	"safari_auto":        &utls.HelloSafari_Auto,
	"safari_16_0":        &utls.HelloSafari_16_0,
	"360":                &utls.Hello360_Auto,
	"360_auto":           &utls.Hello360_Auto,
	"360_7_5":            &utls.Hello360_7_5,
	"360_11_0":           &utls.Hello360_11_0,
	"qq":                 &utls.HelloQQ_Auto,
	"qq_auto":            &utls.HelloQQ_Auto,
	"qq_11_1":            &utls.HelloQQ_11_1,
}

// nameToUtlsClientHelloID resolves a fingerprint name case-insensitively, the
// way Xray and sing-box accept the "fp" share-link parameter, with the same
// aliases ("android" for the Android 11 OkHttp parrot, plus the newer
// chrome_106_shuffle/chrome_120/chrome_131/chrome_133/firefox_120 names this
// uTLS revision provides).
func nameToUtlsClientHelloID(name string) (*utls.ClientHelloID, error) {
	clientHelloID, ok := clientHelloIDMap[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return nil, fmt.Errorf("unknown uTLS Client Hello ID: %s", name)
	}
	return clientHelloID, nil
}

// NameToUtlsClientHelloID resolves a fingerprint name to a utls.ClientHelloID.
// Exported for transport combinators that build their own utls conns
// (e.g. shadowtls).
func NameToUtlsClientHelloID(name string) (*utls.ClientHelloID, error) {
	return nameToUtlsClientHelloID(name)
}

// FingerprintHeaders returns the browser-consistent HTTP headers for a
// configured fingerprint name ("chrome_auto", "firefox_105", ...). Unknown or
// empty names fall back to the default browser headers instead of erroring:
// the caller is a transport handshake, not a validator, and missing
// fingerprint context must not break the connection.
func FingerprintHeaders(name string) http.Header {
	id, err := nameToUtlsClientHelloID(name)
	if err != nil {
		id = nil
	}
	return ua.Headers(id)
}

// FingerprintUserAgent returns just the User-Agent for a fingerprint name.
func FingerprintUserAgent(name string) string {
	id, err := nameToUtlsClientHelloID(name)
	if err != nil {
		id = nil
	}
	return ua.UserAgent(id)
}

// insertBeforeTrailingExtensions inserts ext before any trailing PSK, padding,
// or GREASE extension so uTLS preserves valid ClientHello extension ordering.
func insertBeforeTrailingExtensions(exts []utls.TLSExtension, ext utls.TLSExtension) []utls.TLSExtension {
	insertAt := len(exts)
	for insertAt > 0 {
		switch exts[insertAt-1].(type) {
		case utls.PreSharedKeyExtension, *utls.UtlsPaddingExtension, *utls.UtlsGREASEExtension:
			insertAt--
		default:
			goto insert
		}
	}
insert:
	exts = append(exts, nil)
	copy(exts[insertAt+1:], exts[insertAt:])
	exts[insertAt] = ext
	return exts
}

// ensureECHExtension guarantees exts contains an EncryptedClientHelloExtension
// slot so uTLS can replace it with the real outer ECH extension during
// MarshalClientHello even on older presets that omit GREASE ECH.
func ensureECHExtension(exts []utls.TLSExtension) []utls.TLSExtension {
	for _, ext := range exts {
		if _, ok := ext.(utls.EncryptedClientHelloExtension); ok {
			return exts
		}
	}
	return insertBeforeTrailingExtensions(exts, utls.BoringGREASEECH())
}

// EnsureALPNExtension updates an existing ALPNExtension in exts or inserts one
// before trailing PSK/padding/GREASE extensions when the preset omits it.
func EnsureALPNExtension(exts []utls.TLSExtension, protos []string) []utls.TLSExtension {
	cp := append([]string(nil), protos...)
	for _, ext := range exts {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = cp
			return exts
		}
	}
	return insertBeforeTrailingExtensions(exts, &utls.ALPNExtension{AlpnProtocols: cp})
}

// NewUClient wraps conn in a uTLS client impersonating id, rewriting any preset
// ALPN extension to match cfg.NextProtos when cfg.NextProtos is non-empty and
// ensuring an ECH extension slot exists when ECH is configured. On error, uConn
// is closed before returning so pooled ClientHello buffers cannot leak. Caller
// owns cfg (clone before passing if shared).
// PinRandomizedTLS13 returns a copy of id with TLSVersMax_Set_VersionTLS13
// pinned to 1.0 when id is a randomized uTLS fingerprint so ClientHello builds
// always negotiate TLS 1.3.
func PinRandomizedTLS13(id utls.ClientHelloID) utls.ClientHelloID {
	if id.Client == utls.HelloRandomized.Client ||
		id.Client == utls.HelloRandomizedALPN.Client ||
		id.Client == utls.HelloRandomizedNoALPN.Client {
		w := utls.DefaultWeights
		if id.Weights != nil {
			w = *id.Weights
		}
		w.TLSVersMax_Set_VersionTLS13 = 1.0
		id.Weights = &w
	}
	return id
}

func NewUClient(conn net.Conn, cfg *utls.Config, id utls.ClientHelloID) (*utls.UConn, error) {
	needALPN := cfg != nil && len(cfg.NextProtos) > 0
	needECH := cfg != nil && len(cfg.EncryptedClientHelloConfigList) > 0
	if (!needALPN && !needECH) || id == utls.HelloGolang {
		return utls.UClient(conn, cfg, id), nil
	}
	if needECH {
		// ECH requires TLS 1.3; pin the randomized spec generator so it never
		// rolls a TLS 1.2-only ClientHello.
		id = PinRandomizedTLS13(id)
	}
	if spec, specErr := utls.UTLSIdToSpec(id); specErr == nil {
		if needALPN {
			spec.Extensions = EnsureALPNExtension(spec.Extensions, cfg.NextProtos)
		}
		if needECH {
			spec.Extensions = ensureECHExtension(spec.Extensions)
		}
		uConn := utls.UClient(conn, cfg, utls.HelloCustom)
		if err := uConn.ApplyPreset(&spec); err != nil {
			_ = uConn.Close()
			return nil, err
		}
		return uConn, nil
	}
	// Fallback for ClientHelloIDs that UTLSIdToSpec does not expand (e.g.
	// HelloGolang): build the state first with ECH cleared so
	// BuildHandshakeState does not fail on a missing ECH slot, then inject
	// BoringGREASEECH and marshal with real ECH.
	var savedECH []byte
	if needECH {
		savedECH = cfg.EncryptedClientHelloConfigList
		cfg.EncryptedClientHelloConfigList = nil
	}
	uConn := utls.UClient(conn, cfg, id)
	if err := uConn.BuildHandshakeState(); err != nil {
		if needECH {
			cfg.EncryptedClientHelloConfigList = savedECH
		}
		_ = uConn.Close()
		return nil, err
	}
	if needALPN {
		uConn.Extensions = EnsureALPNExtension(uConn.Extensions, cfg.NextProtos)
	}
	if needECH {
		cfg.EncryptedClientHelloConfigList = savedECH
		uConn.Extensions = ensureECHExtension(uConn.Extensions)
	}
	if err := uConn.MarshalClientHello(); err != nil {
		_ = uConn.Close()
		return nil, err
	}
	return uConn, nil
}
