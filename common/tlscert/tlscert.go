// Package tlscert provides unified custom root CA, SHA-256 certificate / SPKI
// pinning, mTLS client certificate, and decoupled hostname verification
// (name-cert-verify) helpers shared across TLS/uTLS and QUIC outbounds.
package tlscert

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"strings"

	utls "github.com/refraction-networking/utls"
)

// Options holds unified TLS certificate and verification settings. All fields
// are comparable value types so Options can participate in wrapper identity.
type Options struct {
	CA                string
	CAPath            string
	AppendSystemRoots bool
	CertPinSHA256     string
	SPKIPinSHA256     string
	ClientCert        string
	ClientCertPath    string
	ClientKey         string
	ClientKeyPath     string
	VerifyName        string
}

// IsEmpty reports whether no TLS certificate or verification override is set.
func (o Options) IsEmpty() bool {
	return o.CA == "" &&
		o.CAPath == "" &&
		o.CertPinSHA256 == "" &&
		o.SPKIPinSHA256 == "" &&
		o.ClientCert == "" &&
		o.ClientCertPath == "" &&
		o.ClientKey == "" &&
		o.ClientKeyPath == "" &&
		o.VerifyName == ""
}

// Merge merges a per-node override on top of a base (global) Options value.
// If override supplies CA or CAPath, it replaces base CA settings and disables
// AppendSystemRoots; otherwise base CA settings are inherited.
func Merge(base, override Options) Options {
	out := base
	if override.CA != "" || override.CAPath != "" {
		out.CA = override.CA
		out.CAPath = override.CAPath
		out.AppendSystemRoots = override.AppendSystemRoots
	}
	if override.CertPinSHA256 != "" {
		out.CertPinSHA256 = override.CertPinSHA256
	}
	if override.SPKIPinSHA256 != "" {
		out.SPKIPinSHA256 = override.SPKIPinSHA256
	}
	if override.ClientCert != "" || override.ClientCertPath != "" || override.ClientKey != "" || override.ClientKeyPath != "" {
		out.ClientCert = override.ClientCert
		out.ClientCertPath = override.ClientCertPath
		out.ClientKey = override.ClientKey
		out.ClientKeyPath = override.ClientKeyPath
	}
	if override.VerifyName != "" {
		out.VerifyName = override.VerifyName
	}
	return out
}

// CanonicalKey returns a deterministic string capturing all non-empty fields.
func (o Options) CanonicalKey() string {
	if o.IsEmpty() {
		return ""
	}
	var b strings.Builder
	write := func(k, v string) {
		if v == "" {
			return
		}
		if b.Len() > 0 {
			b.WriteByte(';')
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(v)
	}
	write("ca", o.CA)
	write("ca_path", o.CAPath)
	if o.AppendSystemRoots && (o.CA != "" || o.CAPath != "") {
		write("ca_append", "1")
	}
	write("pin_sha256", o.CertPinSHA256)
	write("spki_sha256", o.SPKIPinSHA256)
	write("client_cert", o.ClientCert)
	write("client_cert_path", o.ClientCertPath)
	write("client_key", o.ClientKey)
	write("client_key_path", o.ClientKeyPath)
	write("name_cert_verify", o.VerifyName)
	return b.String()
}

func firstNonEmpty(q url.Values, keys ...string) string {
	for _, k := range keys {
		if v := q.Get(k); v != "" {
			return v
		}
	}
	return ""
}

// ParseQuery parses unified TLS certificate options from URI query parameters.
func ParseQuery(q url.Values) Options {
	return Options{
		CA:             firstNonEmpty(q, "ca", "ca_str", "ca-str"),
		CAPath:         firstNonEmpty(q, "ca_path", "ca-path", "ca_file", "ca-file", "ca_cert"),
		CertPinSHA256:  firstNonEmpty(q, "pin_sha256", "pin-sha256", "pinSHA256", "cert_sha256", "cert-sha256", "cert_pin_sha256", "fingerprint_sha256"),
		SPKIPinSHA256:  firstNonEmpty(q, "spki_sha256", "spki-sha256", "pin_spki_sha256", "pin-spki-sha256", "pubkey_sha256", "certificate_public_key_sha256"),
		ClientCert:     firstNonEmpty(q, "client_cert", "client-cert", "certificate"),
		ClientCertPath: firstNonEmpty(q, "client_cert_path", "client-cert-path", "certificate_path", "certificate-path"),
		ClientKey:      firstNonEmpty(q, "client_key", "client-key", "private_key", "private-key"),
		ClientKeyPath:  firstNonEmpty(q, "client_key_path", "client-key-path", "private_key_path", "private-key-path"),
		VerifyName:     firstNonEmpty(q, "name_cert_verify", "name-cert-verify", "cert_verify_name", "cert-verify-name", "verify_name", "verify-name"),
	}
}

// Compiled holds pre-parsed CA pool, client certificate, and SHA-256 pin lists
// so TLS handshakes perform no file I/O or PEM decoding.
type Compiled struct {
	rootCAs    *x509.CertPool
	stdCerts   []tls.Certificate
	utlsCerts  []utls.Certificate
	certPins   [][sha256.Size]byte
	spkiPins   [][sha256.Size]byte
	verifyName string
}

// IsEmpty reports whether c carries no active TLS customizations.
func (c *Compiled) IsEmpty() bool {
	return c == nil || (c.rootCAs == nil && len(c.stdCerts) == 0 && len(c.certPins) == 0 && len(c.spkiPins) == 0 && c.verifyName == "")
}

func decodeBase64Any(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("tlscert: invalid base64 value")
}

func loadPEM(inline, path, label string) ([]byte, error) {
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("tlscert: read %s %q: %w", label, path, err)
		}
		return b, nil
	}
	if inline == "" {
		return nil, nil
	}
	trimmed := strings.TrimSpace(inline)
	if strings.Contains(trimmed, "-----BEGIN") {
		return []byte(trimmed), nil
	}
	b, err := decodeBase64Any(trimmed)
	if err != nil {
		return nil, fmt.Errorf("tlscert: decode inline %s: %w", label, err)
	}
	return b, nil
}

// ValidateCAFile checks that path exists and contains at least one valid PEM certificate.
func ValidateCAFile(path string) error {
	if path == "" {
		return nil
	}
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("tlscert: read ca_path %q: %w", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return fmt.Errorf("tlscert: ca_path %q contains no valid PEM certificates", path)
	}
	return nil
}

func parsePins(raw, label string) ([][sha256.Size]byte, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out [][sha256.Size]byte
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		pin, err := parseSinglePin(tok)
		if err != nil {
			return nil, fmt.Errorf("tlscert: invalid %s %q: %w", label, tok, err)
		}
		out = append(out, pin)
	}
	return out, nil
}

func parseSinglePin(tok string) ([sha256.Size]byte, error) {
	var pin [sha256.Size]byte
	lower := strings.ToLower(tok)
	for _, prefix := range []string{"sha256:", "sha256/", "cert:", "spki:"} {
		if strings.HasPrefix(lower, prefix) {
			tok = strings.TrimSpace(tok[len(prefix):])
			lower = strings.ToLower(tok)
			break
		}
	}
	hexClean := strings.ReplaceAll(strings.ReplaceAll(lower, ":", ""), "-", "")
	if len(hexClean) == hex.EncodedLen(sha256.Size) {
		if b, err := hex.DecodeString(hexClean); err == nil && len(b) == sha256.Size {
			copy(pin[:], b)
			return pin, nil
		}
	}
	if b, err := decodeBase64Any(tok); err == nil && len(b) == sha256.Size {
		copy(pin[:], b)
		return pin, nil
	}
	return pin, fmt.Errorf("expected 32-byte SHA-256 hex or base64 digest")
}

// Compile validates and pre-parses opts into a reusable Compiled struct.
// Returns (nil, nil) when opts is empty.
func Compile(opts Options) (*Compiled, error) {
	if opts.IsEmpty() {
		return nil, nil
	}
	c := &Compiled{
		verifyName: strings.TrimSpace(opts.VerifyName),
	}

	if opts.CA != "" || opts.CAPath != "" {
		var pool *x509.CertPool
		if opts.AppendSystemRoots {
			var err error
			pool, err = x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
		} else {
			pool = x509.NewCertPool()
		}
		if opts.CAPath != "" {
			pemBytes, err := loadPEM("", opts.CAPath, "ca_path")
			if err != nil {
				return nil, err
			}
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, fmt.Errorf("tlscert: ca_path %q contains no valid PEM certificates", opts.CAPath)
			}
		}
		if opts.CA != "" {
			pemBytes, err := loadPEM(opts.CA, "", "ca")
			if err != nil {
				return nil, err
			}
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, fmt.Errorf("tlscert: inline ca contains no valid PEM certificates")
			}
		}
		c.rootCAs = pool
	}

	hasCert := opts.ClientCert != "" || opts.ClientCertPath != ""
	hasKey := opts.ClientKey != "" || opts.ClientKeyPath != ""
	if hasCert != hasKey {
		return nil, fmt.Errorf("tlscert: client certificate and private key must both be provided for mTLS")
	}
	if hasCert {
		certPEM, err := loadPEM(opts.ClientCert, opts.ClientCertPath, "client_cert")
		if err != nil {
			return nil, err
		}
		keyPEM, err := loadPEM(opts.ClientKey, opts.ClientKeyPath, "client_key")
		if err != nil {
			return nil, err
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("tlscert: load client keypair: %w", err)
		}
		c.stdCerts = []tls.Certificate{pair}
		c.utlsCerts = []utls.Certificate{{
			Certificate: pair.Certificate,
			PrivateKey:  pair.PrivateKey,
			Leaf:        pair.Leaf,
		}}
	}

	var err error
	if c.certPins, err = parsePins(opts.CertPinSHA256, "pin_sha256"); err != nil {
		return nil, err
	}
	if c.spkiPins, err = parsePins(opts.SPKIPinSHA256, "spki_sha256"); err != nil {
		return nil, err
	}
	return c, nil
}

func matchAnyPin(digest [sha256.Size]byte, pins [][sha256.Size]byte) bool {
	for i := range pins {
		if digest == pins[i] {
			return true
		}
	}
	return false
}

func buildVerifier(
	c *Compiled,
	roots *x509.CertPool,
	insecureSkipVerify bool,
	prev func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error,
) (newSkip bool, verifier func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error) {
	hasPins := len(c.certPins) > 0 || len(c.spkiPins) > 0
	if !hasPins && (c.verifyName == "" || insecureSkipVerify) {
		return insecureSkipVerify, prev
	}
	verifyName := c.verifyName
	certPins := c.certPins
	spkiPins := c.spkiPins
	verifier = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("tlscert: server presented no certificates")
		}
		if hasPins {
			var parsed []*x509.Certificate
			ensureParsed := func() ([]*x509.Certificate, error) {
				if parsed != nil {
					return parsed, nil
				}
				parsed = make([]*x509.Certificate, 0, len(rawCerts))
				for _, raw := range rawCerts {
					cert, err := x509.ParseCertificate(raw)
					if err != nil {
						return nil, fmt.Errorf("tlscert: parse peer certificate: %w", err)
					}
					parsed = append(parsed, cert)
				}
				return parsed, nil
			}
			if len(certPins) > 0 {
				matched := false
				for _, raw := range rawCerts {
					if matchAnyPin(sha256.Sum256(raw), certPins) {
						matched = true
						break
					}
				}
				if !matched {
					return fmt.Errorf("tlscert: peer certificate SHA-256 did not match pin_sha256")
				}
			}
			if len(spkiPins) > 0 {
				certs, err := ensureParsed()
				if err != nil {
					return err
				}
				matched := false
				for _, cert := range certs {
					if matchAnyPin(sha256.Sum256(cert.RawSubjectPublicKeyInfo), spkiPins) {
						matched = true
						break
					}
				}
				if !matched {
					return fmt.Errorf("tlscert: peer SPKI SHA-256 did not match spki_sha256")
				}
			}
			if verifyName != "" {
				certs, err := ensureParsed()
				if err != nil {
					return err
				}
				if err := certs[0].VerifyHostname(verifyName); err != nil {
					return fmt.Errorf("tlscert: hostname verification for %q failed: %w", verifyName, err)
				}
			}
		} else {
			// Full chain verification against decoupled VerifyName.
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("tlscert: parse leaf certificate: %w", err)
			}
			var intermediates *x509.CertPool
			if len(rawCerts) > 1 {
				intermediates = x509.NewCertPool()
				for _, raw := range rawCerts[1:] {
					ic, err := x509.ParseCertificate(raw)
					if err != nil {
						return fmt.Errorf("tlscert: parse intermediate certificate: %w", err)
					}
					intermediates.AddCert(ic)
				}
			}
			opts := x509.VerifyOptions{
				DNSName:       verifyName,
				Roots:         roots,
				Intermediates: intermediates,
			}
			chains, err := leaf.Verify(opts)
			if err != nil {
				return fmt.Errorf("tlscert: verify certificate for %q: %w", verifyName, err)
			}
			verifiedChains = chains
		}
		if prev != nil {
			return prev(rawCerts, verifiedChains)
		}
		return nil
	}
	return true, verifier
}

// ApplyToUTLS applies pre-compiled c onto cfg. No-op when c is empty.
func (c *Compiled) ApplyToUTLS(cfg *utls.Config) {
	if c.IsEmpty() || cfg == nil {
		return
	}
	if c.rootCAs != nil {
		cfg.RootCAs = c.rootCAs
	}
	if len(c.utlsCerts) > 0 {
		cfg.Certificates = c.utlsCerts
	}
	cfg.InsecureSkipVerify, cfg.VerifyPeerCertificate = buildVerifier(
		c, cfg.RootCAs, cfg.InsecureSkipVerify, cfg.VerifyPeerCertificate,
	)
}

// ApplyToStdTLS applies pre-compiled c onto cfg. No-op when c is empty.
func (c *Compiled) ApplyToStdTLS(cfg *tls.Config) {
	if c.IsEmpty() || cfg == nil {
		return
	}
	if c.rootCAs != nil {
		cfg.RootCAs = c.rootCAs
	}
	if len(c.stdCerts) > 0 {
		cfg.Certificates = c.stdCerts
	}
	cfg.InsecureSkipVerify, cfg.VerifyPeerCertificate = buildVerifier(
		c, cfg.RootCAs, cfg.InsecureSkipVerify, cfg.VerifyPeerCertificate,
	)
}

// ApplyUTLS compiles opts and applies them onto cfg. Fast no-op when opts is empty.
func ApplyUTLS(cfg *utls.Config, opts Options) error {
	if opts.IsEmpty() || cfg == nil {
		return nil
	}
	c, err := Compile(opts)
	if err != nil {
		return err
	}
	c.ApplyToUTLS(cfg)
	return nil
}

// ApplyStdTLS compiles opts and applies them onto cfg. Fast no-op when opts is empty.
func ApplyStdTLS(cfg *tls.Config, opts Options) error {
	if opts.IsEmpty() || cfg == nil {
		return nil
	}
	c, err := Compile(opts)
	if err != nil {
		return err
	}
	c.ApplyToStdTLS(cfg)
	return nil
}
