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
	// QuicV2 offers QUIC v2 (RFC 9369) in the first packet.
	QuicV2 bool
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
			InsecureSkipVerify: s.Insecure || s.PinSHA256 != "" || option.AllowInsecure,
		},
		SNI:      s.Sni,
		User:     s.User,
		Password: s.Password,
		Flags:    flags,
	}

	feature1 := &hysteria2.Feature1{
		UDPHopInterval: option.UDPHopInterval,
		ObfsPassword:   s.ObfsPassword,
	}
	maxRx, maxTx := s.MaxRx, s.MaxTx
	if maxRx == 0 && option.BandwidthMaxRx != "" {
		v, perr := bandwidth.Parse(option.BandwidthMaxRx)
		if perr != nil {
			return nil, fmt.Errorf("invalid bandwidth value for MaxRx: %w", perr)
		}
		maxRx = v
	}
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
	header.QuicRxRTT = s.RTT
	if header.QuicRxRTT == 0 {
		header.QuicRxRTT = option.BandwidthRTT
	}
	header.Feature1 = feature1

	if s.PinSHA256 != "" {
		nHash := normalizeCertHash(s.PinSHA256)
		header.TlsConfig.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			certHashes := make([]string, 0, len(rawCerts))
			for _, cert := range rawCerts {
				hash := sha256.Sum256(cert)
				hashHex := hex.EncodeToString(hash[:])
				certHashes = append(certHashes, hashHex)
				if hashHex == nHash {
					return nil
				}
			}
			// No match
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
// QuicV2Requested reports whether a link asks for QUIC v2 (RFC 9369) in the
// first packet via ?quic_version=2 (or the quicv2=1 alias).
func QuicV2Requested(q url.Values) bool {
	v := q.Get("quic_version")
	if v == "" {
		v = q.Get("quic-version")
	}
	return v == "2" || v == "v2" || q.Get("quicv2") == "1"
}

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
	u.Host = host + ":" + portSpec
	return u, nil
}

func ParseHysteria2URL(link string) (*Hysteria2, error) {
	u, err := parsePortHoppingURL(link)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	var insecure bool
	if insecureValue := q.Get("insecure"); insecureValue != "" {
		insecure, err = strconv.ParseBool(q.Get("insecure"))
		if err != nil {
			return nil, dialer.InvalidParameterErr
		}
	}
	var maxTx, maxRx uint64
	if v := q.Get("maxTx"); v != "" {
		maxTx, err = bandwidth.Parse(v)
		if err != nil {
			return nil, dialer.InvalidParameterErr
		}
	}
	if v := q.Get("maxRx"); v != "" {
		maxRx, err = bandwidth.Parse(v)
		if err != nil {
			return nil, dialer.InvalidParameterErr
		}
	}
	var rtt time.Duration
	if v := q.Get("rtt"); v != "" {
		rtt, err = time.ParseDuration(v)
		if err != nil || rtt <= 0 {
			return nil, dialer.InvalidParameterErr
		}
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
	conf := &Hysteria2{
		Name:         u.Fragment,
		User:         u.User.Username(),
		Server:       u.Host,
		Insecure:     insecure,
		Sni:          q.Get("sni"),
		PinSHA256:    q.Get("pinSHA256"),
		MaxTx:        maxTx,
		MaxRx:        maxRx,
		RTT:          rtt,
		ObfsPassword: obfsPassword,
		QuicV2:       QuicV2Requested(q),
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
	if s.QuicV2 {
		q.Set("quic_version", "2")
	}
	t.RawQuery = q.Encode()
	return t.String()
}
