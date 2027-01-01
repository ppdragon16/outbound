package wireguard

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	wgproto "github.com/daeuniverse/outbound/protocol/wireguard"
)

func init() {
	dialer.FromLinkRegister("wireguard", NewWireGuard)
	dialer.FromLinkRegister("wg", NewWireGuard)
	dialer.FromLinkRegister("awg", NewWireGuard)
	dialer.FromLinkRegister("amneziawg", NewWireGuard)
}

// WireGuard holds parsed URI options for a WireGuard / WARP / AmneziaWG outbound.
type WireGuard struct {
	Name            string
	Scheme          string
	PrivateKey      wgproto.Key
	LocalAddresses  []netip.Prefix
	MTU             int
	DNSServers      []netip.AddrPort
	RefreshInterval time.Duration
	Peers           []wgproto.PeerConfig
	Amnezia         wgproto.AmneziaConfig
}

func NewWireGuard(link string) (dialer.Dialer, *dialer.Property, error) {
	w, err := ParseWireGuardURL(link)
	if err != nil {
		return nil, nil, err
	}
	addr := ""
	if len(w.Peers) > 0 {
		addr = w.Peers[0].Endpoint
	}
	return w, &dialer.Property{
		Name:     w.Name,
		Address:  addr,
		Protocol: "wireguard",
		Link:     w.ExportToURL(),
	}, nil
}

type peerJSON struct {
	Endpoint            string          `json:"endpoint,omitempty"`
	Server              string          `json:"server,omitempty"`
	Port                uint16          `json:"port,omitempty"`
	PublicKey           string          `json:"public_key,omitempty"`
	PublicKeyDash       string          `json:"public-key,omitempty"`
	PublicKeyCamel      string          `json:"publicKey,omitempty"`
	PresharedKey        string          `json:"preshared_key,omitempty"`
	PreSharedKey        string          `json:"pre_shared_key,omitempty"`
	PreSharedKeyDash    string          `json:"pre-shared-key,omitempty"`
	PresharedKeyCamel   string          `json:"presharedKey,omitempty"`
	AllowedIPs          []string        `json:"allowed_ips,omitempty"`
	AllowedIPsDash      []string        `json:"allowed-ips,omitempty"`
	AllowedIPsCamel     []string        `json:"allowedIPs,omitempty"`
	Reserved            json.RawMessage `json:"reserved,omitempty"`
	Keepalive           int             `json:"keepalive,omitempty"`
	PersistentKeepalive int             `json:"persistent_keepalive,omitempty"`
	KeepaliveInterval   int             `json:"persistent_keepalive_interval,omitempty"`
}

func firstString(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func parsePrefixOrIP(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Prefix{}, fmt.Errorf("%w: empty prefix", dialer.InvalidParameterErr)
	}
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%w: invalid prefix %q: %v", dialer.InvalidParameterErr, raw, err)
		}
		return p, nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%w: invalid IP %q: %v", dialer.InvalidParameterErr, raw, err)
	}
	addr = addr.Unmap()
	bits := 128
	if addr.Is4() {
		bits = 32
	}
	return netip.PrefixFrom(addr, bits), nil
}

func parseReservedString(s string) ([3]byte, error) {
	var out [3]byte
	s = strings.TrimSpace(s)
	if s == "" {
		return out, nil
	}
	if strings.Contains(s, ",") {
		parts := strings.Split(s, ",")
		if len(parts) != 3 {
			return out, fmt.Errorf("%w: reserved CSV must have 3 bytes", dialer.InvalidParameterErr)
		}
		for i, p := range parts {
			v, err := strconv.ParseUint(strings.TrimSpace(p), 10, 8)
			if err != nil {
				return out, fmt.Errorf("%w: invalid reserved byte %q", dialer.InvalidParameterErr, p)
			}
			out[i] = byte(v)
		}
		return out, nil
	}
	hexStr := strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if len(hexStr) == 6 {
		if b, err := hex.DecodeString(hexStr); err == nil && len(b) == 3 {
			copy(out[:], b)
			return out, nil
		}
	}
	norm := strings.ReplaceAll(s, " ", "+")
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(norm); err == nil && len(b) == 3 {
			copy(out[:], b)
			return out, nil
		}
	}
	return out, fmt.Errorf("%w: invalid reserved value %q", dialer.InvalidParameterErr, s)
}

func parseReservedJSON(raw json.RawMessage) ([3]byte, error) {
	var out [3]byte
	if len(raw) == 0 {
		return out, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return parseReservedString(s)
	}
	var arr []uint8
	if err := json.Unmarshal(raw, &arr); err == nil {
		if len(arr) == 0 {
			return out, nil
		}
		if len(arr) != 3 {
			return out, fmt.Errorf("%w: reserved array must have 3 bytes", dialer.InvalidParameterErr)
		}
		copy(out[:], arr)
		return out, nil
	}
	return out, fmt.Errorf("%w: invalid JSON reserved field", dialer.InvalidParameterErr)
}

func parseDNSList(raw string) ([]netip.AddrPort, error) {
	parts := dialer.SplitCSV(raw)
	if len(parts) == 0 {
		return nil, nil
	}
	out := make([]netip.AddrPort, 0, len(parts))
	for _, p := range parts {
		if ap, err := netip.ParseAddrPort(p); err == nil {
			if ap.Port() == 0 {
				return nil, fmt.Errorf("%w: invalid DNS server port 0 in %q", dialer.InvalidParameterErr, p)
			}
			out = append(out, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
			continue
		}
		ip, err := netip.ParseAddr(p)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid DNS server %q", dialer.InvalidParameterErr, p)
		}
		out = append(out, netip.AddrPortFrom(ip.Unmap(), 53))
	}
	return out, nil
}

func parseIntQuery(q url.Values, keys ...string) (int, error) {
	v := dialer.FirstNonEmptyQuery(q, keys...)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid integer %q for %s", dialer.InvalidParameterErr, v, keys[0])
	}
	return n, nil
}

func parsePeersJSON(raw string) ([]wgproto.PeerConfig, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var data []byte
	if strings.HasPrefix(raw, "[") {
		data = []byte(raw)
	} else {
		norm := strings.ReplaceAll(raw, " ", "+")
		var decErr error
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(norm); err == nil {
				data = b
				decErr = nil
				break
			} else {
				decErr = err
			}
		}
		if decErr != nil {
			return nil, fmt.Errorf("%w: invalid peers JSON/base64: %v", dialer.InvalidParameterErr, decErr)
		}
	}
	var list []peerJSON
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("%w: decode peers JSON: %v", dialer.InvalidParameterErr, err)
	}
	peers := make([]wgproto.PeerConfig, 0, len(list))
	seenPub := make(map[wgproto.Key]struct{}, len(list))
	for i, pj := range list {
		ep := pj.Endpoint
		if ep == "" && pj.Server != "" && pj.Port > 0 {
			ep = net.JoinHostPort(strings.Trim(pj.Server, "[]"), strconv.Itoa(int(pj.Port)))
		}
		if ep != "" {
			host, portStr, serr := net.SplitHostPort(ep)
			if serr != nil || host == "" {
				return nil, fmt.Errorf("%w: peer %d invalid endpoint %q", dialer.InvalidParameterErr, i, ep)
			}
			portNum, perr := strconv.Atoi(portStr)
			if perr != nil || portNum < 1 || portNum > 65535 {
				return nil, fmt.Errorf("%w: peer %d invalid endpoint port %q", dialer.InvalidParameterErr, i, portStr)
			}
		}
		pubStr := firstString(pj.PublicKey, pj.PublicKeyDash, pj.PublicKeyCamel)
		pub, err := wgproto.ParseKey(pubStr)
		if err != nil || pub.IsZero() {
			return nil, fmt.Errorf("%w: peer %d public key: %v", dialer.InvalidParameterErr, i, err)
		}
		if _, dup := seenPub[pub]; dup {
			return nil, fmt.Errorf("%w: peer %d duplicate public key", dialer.InvalidParameterErr, i)
		}
		seenPub[pub] = struct{}{}
		var psk wgproto.Key
		if pskStr := firstString(pj.PresharedKey, pj.PreSharedKey, pj.PreSharedKeyDash, pj.PresharedKeyCamel); pskStr != "" {
			psk, err = wgproto.ParseKey(pskStr)
			if err != nil {
				return nil, fmt.Errorf("%w: peer %d preshared key: %v", dialer.InvalidParameterErr, i, err)
			}
		}
		rawAllowed := pj.AllowedIPs
		if len(rawAllowed) == 0 {
			rawAllowed = pj.AllowedIPsDash
		}
		if len(rawAllowed) == 0 {
			rawAllowed = pj.AllowedIPsCamel
		}
		var allowed []netip.Prefix
		for _, s := range rawAllowed {
			p, err := parsePrefixOrIP(s)
			if err != nil {
				return nil, err
			}
			allowed = append(allowed, p)
		}
		reserved, err := parseReservedJSON(pj.Reserved)
		if err != nil {
			return nil, fmt.Errorf("peer %d: %w", i, err)
		}
		ka := pj.Keepalive
		if ka == 0 {
			ka = pj.PersistentKeepalive
		}
		if ka == 0 {
			ka = pj.KeepaliveInterval
		}
		if ka < 0 || int64(ka) > math.MaxInt64/int64(time.Second) {
			return nil, fmt.Errorf("%w: peer %d invalid keepalive %d", dialer.InvalidParameterErr, i, ka)
		}
		peers = append(peers, wgproto.PeerConfig{
			Endpoint:            ep,
			PublicKey:           pub,
			PresharedKey:        psk,
			AllowedIPs:          allowed,
			PersistentKeepalive: time.Duration(ka) * time.Second,
			Reserved:            reserved,
		})
	}
	return peers, nil
}

// ParseWireGuardURL parses wireguard://, wg://, awg://, or amneziawg:// links.
func ParseWireGuardURL(link string) (*WireGuard, error) {
	scheme, _, ok := strings.Cut(link, "://")
	if !ok {
		return nil, dialer.InvalidParameterErr
	}
	scheme = strings.ToLower(scheme)
	switch scheme {
	case "wireguard", "wg", "awg", "amneziawg":
	default:
		return nil, fmt.Errorf("%w: unsupported scheme %q", dialer.InvalidParameterErr, scheme)
	}
	u, err := url.Parse(link)
	if err != nil {
		return nil, err
	}
	q := u.Query()

	privStr := u.User.Username()
	if privStr == "" {
		privStr = dialer.FirstNonEmptyQuery(q, "private_key", "privatekey", "private-key")
	}
	privKey, err := wgproto.ParseKey(privStr)
	if err != nil || privKey.IsZero() || wgproto.PublicKey(privKey).IsZero() {
		return nil, fmt.Errorf("%w: private key: %v", dialer.InvalidParameterErr, err)
	}

	var localAddrs []netip.Prefix
	for _, s := range dialer.SplitCSV(dialer.FirstNonEmptyQuery(q, "address", "ip", "local_address", "local-address")) {
		p, err := parsePrefixOrIP(s)
		if err != nil {
			return nil, err
		}
		localAddrs = append(localAddrs, p)
	}
	for _, s := range dialer.SplitCSV(dialer.FirstNonEmptyQuery(q, "ipv6", "ip6")) {
		p, err := parsePrefixOrIP(s)
		if err != nil {
			return nil, err
		}
		localAddrs = append(localAddrs, p)
	}
	if len(localAddrs) == 0 {
		return nil, fmt.Errorf("%w: missing local address", dialer.InvalidParameterErr)
	}

	mtu, err := parseIntQuery(q, "mtu")
	if err != nil {
		return nil, err
	}
	minMTU := 576
	for _, a := range localAddrs {
		if a.Addr().Is6() {
			minMTU = 1280
			break
		}
	}
	if mtu < 0 || (mtu != 0 && (mtu < minMTU || mtu > 65535)) {
		return nil, fmt.Errorf("%w: invalid mtu %d (want %d..65535)", dialer.InvalidParameterErr, mtu, minMTU)
	}
	dnsServers, err := parseDNSList(q.Get("dns"))
	if err != nil {
		return nil, err
	}
	refresh, err := dialer.ParseDurationSeconds(q, "refresh_interval", "refresh-server-ip-interval", "refresh")
	if err != nil {
		return nil, err
	}

	var peers []wgproto.PeerConfig
	if rawPeers := q.Get("peers"); rawPeers != "" {
		peers, err = parsePeersJSON(rawPeers)
		if err != nil {
			return nil, err
		}
	}
	if len(peers) == 0 {
		if u.Hostname() == "" {
			return nil, fmt.Errorf("%w: missing wireguard endpoint host", dialer.InvalidParameterErr)
		}
		p, perr := strconv.Atoi(u.Port())
		if perr != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("%w: invalid wireguard port %q", dialer.InvalidParameterErr, u.Port())
		}
		pubStr := dialer.FirstNonEmptyQuery(q, "publickey", "public_key", "public-key", "peer_public_key", "pub")
		pubKey, err := wgproto.ParseKey(pubStr)
		if err != nil || pubKey.IsZero() {
			return nil, fmt.Errorf("%w: public key: %v", dialer.InvalidParameterErr, err)
		}
		var psk wgproto.Key
		if pskStr := dialer.FirstNonEmptyQuery(q, "presharedkey", "preshared_key", "pre_shared_key", "pre-shared-key", "psk"); pskStr != "" {
			psk, err = wgproto.ParseKey(pskStr)
			if err != nil {
				return nil, fmt.Errorf("%w: preshared key: %v", dialer.InvalidParameterErr, err)
			}
		}
		reserved, err := parseReservedString(q.Get("reserved"))
		if err != nil {
			return nil, err
		}
		var allowed []netip.Prefix
		for _, s := range dialer.SplitCSV(dialer.FirstNonEmptyQuery(q, "allowed_ips", "allowed-ips", "allowedips")) {
			pr, err := parsePrefixOrIP(s)
			if err != nil {
				return nil, err
			}
			allowed = append(allowed, pr)
		}
		var ka time.Duration
		rawKA := strings.TrimSpace(dialer.FirstNonEmptyQuery(q, "keepalive", "persistent_keepalive", "persistent-keepalive", "persistent_keepalive_interval"))
		if rawKA != "" && rawKA != "0" && rawKA != "0s" {
			ka, err = dialer.ParseDurationSeconds(q, "keepalive", "persistent_keepalive", "persistent-keepalive", "persistent_keepalive_interval")
			if err != nil {
				return nil, err
			}
		}
		peers = append(peers, wgproto.PeerConfig{
			Endpoint:            u.Host,
			PublicKey:           pubKey,
			PresharedKey:        psk,
			AllowedIPs:          allowed,
			PersistentKeepalive: ka,
			Reserved:            reserved,
		})
	}

	for i, p := range peers {
		if _, err := wgproto.SharedSecret(privKey, p.PublicKey); err != nil {
			return nil, fmt.Errorf("%w: peer %d public key: %v", dialer.InvalidParameterErr, i, err)
		}
	}

	var amz wgproto.AmneziaConfig
	if amz.Jc, err = parseIntQuery(q, "jc"); err != nil {
		return nil, err
	}
	if amz.Jmin, err = parseIntQuery(q, "jmin"); err != nil {
		return nil, err
	}
	if amz.Jmax, err = parseIntQuery(q, "jmax"); err != nil {
		return nil, err
	}
	if amz.S1, err = parseIntQuery(q, "s1"); err != nil {
		return nil, err
	}
	if amz.S2, err = parseIntQuery(q, "s2"); err != nil {
		return nil, err
	}
	if amz.S3, err = parseIntQuery(q, "s3"); err != nil {
		return nil, err
	}
	if amz.S4, err = parseIntQuery(q, "s4"); err != nil {
		return nil, err
	}
	if amz.H1, err = wgproto.ParseHeaderRange(q.Get("h1")); err != nil {
		return nil, fmt.Errorf("%w: %v", dialer.InvalidParameterErr, err)
	}
	if amz.H2, err = wgproto.ParseHeaderRange(q.Get("h2")); err != nil {
		return nil, fmt.Errorf("%w: %v", dialer.InvalidParameterErr, err)
	}
	if amz.H3, err = wgproto.ParseHeaderRange(q.Get("h3")); err != nil {
		return nil, fmt.Errorf("%w: %v", dialer.InvalidParameterErr, err)
	}
	if amz.H4, err = wgproto.ParseHeaderRange(q.Get("h4")); err != nil {
		return nil, fmt.Errorf("%w: %v", dialer.InvalidParameterErr, err)
	}
	amz.I1 = q.Get("i1")
	amz.I2 = q.Get("i2")
	amz.I3 = q.Get("i3")
	amz.I4 = q.Get("i4")
	amz.I5 = q.Get("i5")
	if err := amz.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", dialer.InvalidParameterErr, err)
	}

	name := u.Fragment
	if name == "" {
		name = "wireguard"
	}
	return &WireGuard{
		Name:            name,
		Scheme:          scheme,
		PrivateKey:      privKey,
		LocalAddresses:  localAddrs,
		MTU:             mtu,
		DNSServers:      dnsServers,
		RefreshInterval: refresh,
		Peers:           peers,
		Amnezia:         amz,
	}, nil
}

// ExportToURL serializes w back into a canonical URI string.
func (w *WireGuard) ExportToURL() string {
	scheme := w.Scheme
	if scheme == "" {
		scheme = "wireguard"
	}
	u := &url.URL{
		Scheme:   scheme,
		User:     url.User(w.PrivateKey.Base64()),
		Fragment: w.Name,
	}
	q := url.Values{}
	addrs := make([]string, len(w.LocalAddresses))
	for i, a := range w.LocalAddresses {
		addrs[i] = a.String()
	}
	q.Set("address", strings.Join(addrs, ","))
	if w.MTU > 0 {
		q.Set("mtu", strconv.Itoa(w.MTU))
	}
	if len(w.DNSServers) > 0 {
		ds := make([]string, len(w.DNSServers))
		for i, d := range w.DNSServers {
			ds[i] = d.String()
		}
		q.Set("dns", strings.Join(ds, ","))
	}
	if w.RefreshInterval > 0 {
		q.Set("refresh_interval", formatDurationCompact(w.RefreshInterval))
	}
	if len(w.Peers) == 1 && w.Peers[0].Endpoint != "" {
		p := w.Peers[0]
		u.Host = p.Endpoint
		q.Set("publickey", p.PublicKey.Base64())
		if !p.PresharedKey.IsZero() {
			q.Set("presharedkey", p.PresharedKey.Base64())
		}
		if p.Reserved != ([3]byte{}) {
			q.Set("reserved", fmt.Sprintf("%d,%d,%d", p.Reserved[0], p.Reserved[1], p.Reserved[2]))
		}
		if len(p.AllowedIPs) > 0 {
			al := make([]string, len(p.AllowedIPs))
			for i, ip := range p.AllowedIPs {
				al[i] = ip.String()
			}
			q.Set("allowed_ips", strings.Join(al, ","))
		}
		if p.PersistentKeepalive > 0 {
			q.Set("keepalive", formatDurationCompact(p.PersistentKeepalive))
		}
	} else if len(w.Peers) >= 1 {
		u.Host = w.Peers[0].Endpoint
		list := make([]peerJSON, len(w.Peers))
		for i, p := range w.Peers {
			pj := peerJSON{
				Endpoint:  p.Endpoint,
				PublicKey: p.PublicKey.Base64(),
			}
			if !p.PresharedKey.IsZero() {
				pj.PresharedKey = p.PresharedKey.Base64()
			}
			for _, ip := range p.AllowedIPs {
				pj.AllowedIPs = append(pj.AllowedIPs, ip.String())
			}
			if p.Reserved != ([3]byte{}) {
				b, _ := json.Marshal([]uint8{p.Reserved[0], p.Reserved[1], p.Reserved[2]})
				pj.Reserved = b
			}
			if p.PersistentKeepalive > 0 {
				pj.Keepalive = int(p.PersistentKeepalive / time.Second)
			}
			list[i] = pj
		}
		if b, err := json.Marshal(list); err == nil {
			q.Set("peers", string(b))
		}
	}
	if w.Amnezia.IsEnabled() {
		a := w.Amnezia
		if a.Jc > 0 {
			q.Set("jc", strconv.Itoa(a.Jc))
		}
		if a.Jmin > 0 {
			q.Set("jmin", strconv.Itoa(a.Jmin))
		}
		if a.Jmax > 0 {
			q.Set("jmax", strconv.Itoa(a.Jmax))
		}
		if a.S1 > 0 {
			q.Set("s1", strconv.Itoa(a.S1))
		}
		if a.S2 > 0 {
			q.Set("s2", strconv.Itoa(a.S2))
		}
		if a.S3 > 0 {
			q.Set("s3", strconv.Itoa(a.S3))
		}
		if a.S4 > 0 {
			q.Set("s4", strconv.Itoa(a.S4))
		}
		if !a.H1.IsZero() {
			q.Set("h1", a.H1.String())
		}
		if !a.H2.IsZero() {
			q.Set("h2", a.H2.String())
		}
		if !a.H3.IsZero() {
			q.Set("h3", a.H3.String())
		}
		if !a.H4.IsZero() {
			q.Set("h4", a.H4.String())
		}
		if a.I1 != "" {
			q.Set("i1", a.I1)
		}
		if a.I2 != "" {
			q.Set("i2", a.I2)
		}
		if a.I3 != "" {
			q.Set("i3", a.I3)
		}
		if a.I4 != "" {
			q.Set("i4", a.I4)
		}
		if a.I5 != "" {
			q.Set("i5", a.I5)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func formatDurationCompact(d time.Duration) string {
	if d%time.Second == 0 {
		return strconv.Itoa(int(d / time.Second))
	}
	return d.String()
}

func (w *WireGuard) Dialer(_ *dialer.ExtraOption, parentDialer netproxy.Dialer) (netproxy.Dialer, error) {
	cfg := &wgproto.Config{
		PrivateKey:      w.PrivateKey,
		LocalAddresses:  w.LocalAddresses,
		MTU:             w.MTU,
		Peers:           w.Peers,
		DNSServers:      w.DNSServers,
		RefreshInterval: w.RefreshInterval,
		Amnezia:         w.Amnezia,
	}
	return protocol.NewDialer("wireguard", parentDialer, protocol.Header{
		ProxyAddress: func() string {
			if len(w.Peers) > 0 {
				return w.Peers[0].Endpoint
			}
			return ""
		}(),
		Feature1: cfg,
	})
}
