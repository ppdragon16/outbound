package dialer

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/daeuniverse/outbound/common/tlscert"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/direct"
)

// NodeOverrides holds per-node TLS certificate, TLS fingerprint/fragment, and
// direct-dialer overrides parsed from link query parameters.
type NodeOverrides struct {
	TLS                 tlscert.Options
	BindInterface       string
	IPVersion           direct.IPVersion
	DomainResolver      string
	TlsImplementation   string
	UtlsImitate         string
	TlsFragment         *bool
	TlsFragmentLength   string
	TlsFragmentInterval string
}

// IsEmpty reports whether no per-node override is configured.
func (o NodeOverrides) IsEmpty() bool {
	return o.TLS.IsEmpty() &&
		o.BindInterface == "" &&
		o.IPVersion == "" &&
		o.DomainResolver == "" &&
		o.TlsImplementation == "" &&
		o.UtlsImitate == "" &&
		o.TlsFragment == nil &&
		o.TlsFragmentLength == "" &&
		o.TlsFragmentInterval == ""
}

// CanonicalKey returns a deterministic string representing o for Property.Link
// identity differentiation. Returns "" when o is empty.
func (o NodeOverrides) CanonicalKey() string {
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
	if tk := o.TLS.CanonicalKey(); tk != "" {
		b.WriteString(tk)
	}
	write("bind_interface", o.BindInterface)
	write("ip_version", string(o.IPVersion))
	write("domain_resolver", o.DomainResolver)
	write("tls_implementation", o.TlsImplementation)
	write("utls_imitate", o.UtlsImitate)
	if o.TlsFragment != nil {
		write("tls_fragment", strconv.FormatBool(*o.TlsFragment))
	}
	write("tls_fragment_length", o.TlsFragmentLength)
	write("tls_fragment_interval", o.TlsFragmentInterval)
	return b.String()
}

// extractLinkQuery extracts query values from link without allocating when no
// '?' precedes '#'. Semicolons are escaped so SIP003 plugin queries and
// Hysteria2 port-hopping ranges parse cleanly.
func extractLinkQuery(link string) (url.Values, bool, error) {
	if idx := strings.IndexByte(link, '#'); idx >= 0 {
		link = link[:idx]
	}
	qIdx := strings.IndexByte(link, '?')
	if qIdx < 0 {
		return nil, false, nil
	}
	raw := link[qIdx+1:]
	if raw == "" {
		return nil, false, nil
	}
	if strings.IndexByte(raw, ';') >= 0 {
		raw = strings.ReplaceAll(raw, ";", "%3B")
	}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return nil, false, fmt.Errorf("%w: invalid link query: %v", InvalidParameterErr, err)
	}
	if len(q) == 0 {
		return nil, false, nil
	}
	return q, true, nil
}

func isNonTLSScheme(scheme string) bool {
	switch strings.ToLower(scheme) {
	case "wireguard", "wg", "awg", "amneziawg",
		"socks", "socks5", "http",
		"shadowsocksr", "ssr",
		"smux", "h2mux", "yamux":
		return true
	default:
		return false
	}
}

// ParseNodeOverridesFromLink parses and validates P1-4 per-node overrides from
// a proxy URI's query string.
func ParseNodeOverridesFromLink(link string) (NodeOverrides, error) {
	q, ok, err := extractLinkQuery(link)
	if err != nil || !ok {
		return NodeOverrides{}, err
	}
	var o NodeOverrides
	scheme, _, _ := strings.Cut(link, "://")
	if !isNonTLSScheme(scheme) {
		o.TLS = tlscert.ParseQuery(q)
	}
	o.BindInterface = strings.TrimSpace(FirstNonEmptyQuery(q, "bind_interface", "bind-interface", "interface"))
	if rawIPVer := FirstNonEmptyQuery(q, "ip_version", "ip-version"); rawIPVer != "" {
		ipVer, err := direct.NormalizeIPVersion(rawIPVer)
		if err != nil {
			return NodeOverrides{}, fmt.Errorf("%w: %v", InvalidParameterErr, err)
		}
		o.IPVersion = ipVer
	}
	o.DomainResolver = strings.TrimSpace(FirstNonEmptyQuery(q, "domain_resolver", "domain-resolver"))
	if o.DomainResolver != "" {
		if err := direct.ValidateDomainResolver(o.DomainResolver); err != nil {
			return NodeOverrides{}, fmt.Errorf("%w: %v", InvalidParameterErr, err)
		}
	}
	if impl := strings.ToLower(strings.TrimSpace(FirstNonEmptyQuery(q, "tls_implementation", "tls-implementation"))); impl != "" {
		if impl != "tls" && impl != "utls" {
			return NodeOverrides{}, fmt.Errorf("%w: invalid tls_implementation %q (want tls or utls)", InvalidParameterErr, impl)
		}
		o.TlsImplementation = impl
	}
	o.UtlsImitate = strings.TrimSpace(FirstNonEmptyQuery(q, "utls_imitate", "utls-imitate"))
	if rawFrag := strings.TrimSpace(FirstNonEmptyQuery(q, "tls_fragment", "tls-fragment")); rawFrag != "" {
		b, err := strconv.ParseBool(rawFrag)
		if err != nil {
			return NodeOverrides{}, fmt.Errorf("%w: invalid tls_fragment %q", InvalidParameterErr, rawFrag)
		}
		o.TlsFragment = &b
	}
	o.TlsFragmentLength = strings.TrimSpace(FirstNonEmptyQuery(q, "tls_fragment_length", "tls-fragment-length"))
	o.TlsFragmentInterval = strings.TrimSpace(FirstNonEmptyQuery(q, "tls_fragment_interval", "tls-fragment-interval"))
	return o, nil
}

type nodeOverrideDialer struct {
	inner     Dialer
	overrides NodeOverrides
}

func wrapWithNodeOverrides(inner Dialer, o NodeOverrides) Dialer {
	if o.IsEmpty() {
		return inner
	}
	return &nodeOverrideDialer{
		inner:     inner,
		overrides: o,
	}
}

func (n *nodeOverrideDialer) Dialer(option *ExtraOption, parentDialer netproxy.Dialer) (netproxy.Dialer, error) {
	var opt ExtraOption
	if option != nil {
		opt = *option
	}
	o := n.overrides
	if !o.TLS.IsEmpty() {
		opt.TLS = tlscert.Merge(opt.TLS, o.TLS)
	}
	if o.TlsImplementation != "" {
		opt.TlsImplementation = o.TlsImplementation
	}
	if o.UtlsImitate != "" {
		opt.UtlsImitate = o.UtlsImitate
		if o.TlsImplementation == "" {
			opt.TlsImplementation = "utls"
		}
	}
	if o.TlsFragment != nil {
		opt.TlsFragment = *o.TlsFragment
	}
	if o.TlsFragmentLength != "" {
		opt.TlsFragmentLength = o.TlsFragmentLength
	}
	if o.TlsFragmentInterval != "" {
		opt.TlsFragmentInterval = o.TlsFragmentInterval
	}

	parent := parentDialer
	if o.BindInterface != "" || o.IPVersion != "" || o.DomainResolver != "" {
		if baseOpt, ok := direct.BaseOptionOf(parentDialer); ok {
			if o.BindInterface != "" {
				baseOpt.BindInterface = o.BindInterface
			}
			if o.IPVersion != "" {
				baseOpt.IPVersion = o.IPVersion
			}
			if o.DomainResolver != "" {
				baseOpt.DomainResolver = o.DomainResolver
			}
			parent = direct.NewDirectDialer(baseOpt)
		}
	}
	return n.inner.Dialer(&opt, parent)
}
