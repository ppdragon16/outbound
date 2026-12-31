package hysteria2

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/daeuniverse/outbound/common/bandwidth"
	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/hysteria2"
	"github.com/daeuniverse/outbound/protocol/hysteria2/client"
)

func init() {
	dialer.FromLinkRegister("hysteria2", NewHysteria2)
	dialer.FromLinkRegister("hy2", NewHysteria2)
}

type Hysteria2 struct {
	Name      string
	User      string
	Password  string
	Server    string
	Insecure  bool
	Sni       string
	PinSHA256 string
	MaxTx     uint64
	MaxRx     uint64
	// RTT overrides the global RTT assumption used for window sizing.
	RTT          time.Duration
	ObfsPassword string
	// Alpn overrides the ALPN protocol list offered in the TLS handshake.
	Alpn []string
	// HopInterval overrides the global UDPHopInterval for port-hopping nodes.
	HopInterval time.Duration
	// QuicV2 offers QUIC v2 (RFC 9369) in the first packet.
	QuicV2 bool
	ECH    ech.Options
}

func NewHysteria2(link string) (dialer.Dialer, *dialer.Property, error) {
	s, err := ParseHysteria2URL(link)
	if err != nil {
		return nil, nil, err
	}
	return s, &dialer.Property{
		Name:     s.Name,
		Address:  s.Server,
		Protocol: "hysteria2",
		Link:     s.ExportToURL(),
	}, nil
}

func (s *Hysteria2) Dialer(option *dialer.ExtraOption, parentDialer netproxy.Dialer) (netproxy.Dialer, error) {
	if option == nil {
		option = &dialer.ExtraOption{}
	}
	var flags protocol.Flags
	if s.QuicV2 {
		flags |= protocol.Flags_Quic_PreferV2
	}
	header := protocol.Header{
		ProxyAddress: s.Server,
		TlsConfig: &utls.Config{
			// A certificate pin replaces CA validation as the trust anchor:
			// the providers' certs are commonly legacy CN-only, which fails
			// normal verification before VerifyPeerCertificate ever runs.
			NextProtos:         s.Alpn,
			InsecureSkipVerify: s.Insecure || s.PinSHA256 != "" || option.AllowInsecure,
		},
		SNI:      s.Sni,
		User:     s.User,
		Password: s.Password,
		Flags:    flags,
		ECH:      dialer.ResolveECH(s.ECH, option),
	}

	hopInterval := s.HopInterval
	if hopInterval == 0 {
		hopInterval = option.UDPHopInterval
	}
	feature1 := &hysteria2.Feature1{
		UDPHopInterval: hopInterval,
		ObfsPassword:   s.ObfsPassword,
	}
	maxRx, rtt, err := dialer.ResolveQuicRx(s.MaxRx, s.RTT, option)
	if err != nil {
		return nil, err
	}
	maxTx := s.MaxTx
	if maxTx == 0 && option.BandwidthMaxTx != "" {
		v, perr := bandwidth.Parse(option.BandwidthMaxTx)
		if perr != nil {
			return nil, fmt.Errorf("invalid bandwidth value for MaxTx: %w", perr)
		}
		maxTx = v
	}
	if maxRx > 0 && maxTx > 0 {
		feature1.BandwidthConfig = client.BandwidthConfig{
			MaxRx: maxRx,
			MaxTx: maxTx,
		}
	}
	// The declared download rate also sizes the QUIC receive windows; it is
	// independent of whether Brutal (which needs both directions) is enabled.
	header.QuicRxBytesPerSec = maxRx
	header.QuicRxRTT = rtt
	header.Feature1 = feature1

	if s.PinSHA256 != "" {
		nHash := normalizeCertHash(s.PinSHA256)
		var wantHash [sha256.Size]byte
		raw, derr := hex.DecodeString(nHash)
		validHex := derr == nil && len(raw) == sha256.Size
		if validHex {
			copy(wantHash[:], raw)
		}
		header.TlsConfig.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if validHex {
				for _, cert := range rawCerts {
					if sha256.Sum256(cert) == wantHash {
						return nil
					}
				}
			}
			certHashes := make([]string, 0, len(rawCerts))
			for _, cert := range rawCerts {
				hash := sha256.Sum256(cert)
				certHashes = append(certHashes, hex.EncodeToString(hash[:]))
			}
			return fmt.Errorf("no matching certificate found, %s not in %v", nHash, certHashes)
		}
	}
	return protocol.NewDialer("hysteria2", parentDialer, header)
}

func normalizeCertHash(hash string) string {
	r := strings.ToLower(hash)
	r = strings.ReplaceAll(r, ":", "")
	r = strings.ReplaceAll(r, "-", "")
	return r
}

// ref: https://v2.hysteria.network/zh/docs/developers/URI-Scheme/

// parsePortHoppingURL parses a hysteria2/hy2 URL using stdlib net/url while
// allowing Hysteria2 port-hopping ranges in the host port (e.g.
// "host:1000-2000,3000" or "[2001:db8::1]:1000-2000").
func parsePortHoppingURL(link string) (*url.URL, error) {
	if u, err := url.Parse(link); err == nil {
		return u, nil
	}
	scheme, rest, ok := strings.Cut(link, "://")
	if !ok || scheme == "" {
		return nil, dialer.InvalidParameterErr
	}
	authority, tail := rest, ""
	if authEnd := strings.IndexAny(rest, "/?#"); authEnd >= 0 {
		authority, tail = rest[:authEnd], rest[authEnd:]
	}
	userPrefix, hostPort := "", authority
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		userPrefix, hostPort = authority[:at+1], authority[at+1:]
	}
	colon := -1
	if strings.HasPrefix(hostPort, "[") {
		if rb := strings.IndexByte(hostPort, ']'); rb >= 0 && rb+1 < len(hostPort) && hostPort[rb+1] == ':' {
			colon = rb + 1
		}
	} else {
		colon = strings.LastIndexByte(hostPort, ':')
	}
	if colon < 0 {
		return url.Parse(link)
	}
	host, portSpec := hostPort[:colon], hostPort[colon+1:]
	if portSpec == "" {
		return url.Parse(link)
	}
	for i := 0; i < len(portSpec); i++ {
		c := portSpec[i]
		if (c < '0' || c > '9') && c != '-' && c != ',' {
			return url.Parse(link)
		}
	}
	u, err := url.Parse(scheme + "://" + userPrefix + host + ":0" + tail)
	if err != nil {
		return nil, err
	}
	u.Host = strings.TrimSuffix(u.Host, ":0") + ":" + portSpec
	return u, nil
}

func ParseHysteria2URL(link string) (*Hysteria2, error) {
	u, err := parsePortHoppingURL(link)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	insecure := dialer.ParseAllowInsecure(q)
	alpn := dialer.ParseALPN(q)
	hopInterval, err := dialer.ParseDurationSeconds(q, "hop_interval", "hop-interval", "udphop_interval")
	if err != nil {
		return nil, err
	}
	maxTx, err := bandwidth.FromQuery(q, "maxTx")
	if err != nil {
		return nil, fmt.Errorf("%w: invalid maxTx: %v", dialer.InvalidParameterErr, err)
	}
	maxRx, err := bandwidth.FromQuery(q, "maxRx")
	if err != nil {
		return nil, fmt.Errorf("%w: invalid maxRx: %v", dialer.InvalidParameterErr, err)
	}
	rtt, err := dialer.ParseRTT(q)
	if err != nil {
		return nil, err
	}
	var obfsPassword string
	if obfsType := q.Get("obfs"); obfsType != "" {
		switch strings.ToLower(obfsType) {
		case "salamander":
			obfsPassword = q.Get("obfs-password")
			if obfsPassword == "" {
				return nil, fmt.Errorf("%w: obfs=salamander requires obfs-password", dialer.InvalidParameterErr)
			}
		default:
			return nil, fmt.Errorf("%w: unknown obfs type %q", dialer.InvalidParameterErr, obfsType)
		}
	}
	echOpts, err := dialer.ParseECH(q)
	if err != nil {
		return nil, err
	}
	conf := &Hysteria2{
		Name:         u.Fragment,
		User:         u.User.Username(),
		Server:       u.Host,
		Insecure:     insecure,
		Sni:          dialer.FirstNonEmptyQuery(q, "peer", "sni"),
		PinSHA256:    q.Get("pinSHA256"),
		MaxTx:        maxTx,
		MaxRx:        maxRx,
		RTT:          rtt,
		ObfsPassword: obfsPassword,
		Alpn:         alpn,
		HopInterval:  hopInterval,
		QuicV2:       dialer.QuicV2Requested(q),
		ECH:          echOpts,
	}
	conf.Password, _ = u.User.Password()
	return conf, nil
}

func (s *Hysteria2) ExportToURL() string {
	t := url.URL{
		Scheme:   "hysteria2",
		Host:     s.Server,
		Fragment: s.Name,
	}
	if s.Password != "" {
		t.User = url.UserPassword(s.User, s.Password)
	} else if s.User != "" {
		t.User = url.User(s.User)
	}
	q := t.Query()
	if s.Insecure {
		q.Set("insecure", "1")
	}
	if s.Sni != "" {
		q.Set("sni", s.Sni)
	}
	if s.PinSHA256 != "" {
		q.Set("pinSHA256", s.PinSHA256)
	}
	if s.MaxTx > 0 {
		q.Set("maxTx", strconv.FormatUint(s.MaxTx, 10))
	}
	if s.MaxRx > 0 {
		q.Set("maxRx", strconv.FormatUint(s.MaxRx, 10))
	}
	if s.RTT > 0 {
		q.Set("rtt", s.RTT.String())
	}
	if s.ObfsPassword != "" {
		q.Set("obfs", "salamander")
		q.Set("obfs-password", s.ObfsPassword)
	}
	if len(s.Alpn) > 0 {
		q.Set("alpn", strings.Join(s.Alpn, ","))
	}
	if s.HopInterval > 0 {
		q.Set("hop_interval", s.HopInterval.String())
	}
	if s.QuicV2 {
		q.Set("quic_version", "2")
	}
	dialer.ExportECH(&q, s.ECH)
	t.RawQuery = q.Encode()
	return t.String()
}
