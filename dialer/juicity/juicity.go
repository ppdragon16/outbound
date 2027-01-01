package juicity

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/common/bandwidth"
	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/common/tlscert"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

func init() {
	dialer.FromLinkRegister("juicity", NewJuicity)
}

type Juicity struct {
	Name                  string
	Server                string
	Port                  int
	User                  string
	Password              string
	Sni                   string
	AllowInsecure         bool
	CongestionControl     string
	Cwnd                  int
	PinnedCertchainSha256 string
	// MaxRx is the link's declared receive bandwidth (bytes/s) from ?maxRx=,
	// used to size the QUIC receive windows; 0 means "use the global option".
	MaxRx uint64
	// RTT overrides the global RTT assumption used for window sizing.
	RTT time.Duration
	// QuicV2 offers QUIC v2 (RFC 9369) in the first packet.
	QuicV2   bool
	Protocol string
	ECH      ech.Options
}

func NewJuicity(link string) (dialer.Dialer, *dialer.Property, error) {
	s, err := ParseJuicityURL(link)
	if err != nil {
		return nil, nil, err
	}
	return s, &dialer.Property{
		Name:     s.Name,
		Address:  net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		Protocol: s.Protocol,
		Link:     s.ExportToURL(),
	}, nil
}

func (s *Juicity) Dialer(option *dialer.ExtraOption, parentDialer netproxy.Dialer) (netproxy.Dialer, error) {
	if option == nil {
		option = &dialer.ExtraOption{}
	}
	d := parentDialer
	var err error
	tlsConfig := &utls.Config{
		NextProtos:         []string{"h3"},
		MinVersion:         utls.VersionTLS13,
		ServerName:         s.Sni,
		InsecureSkipVerify: s.AllowInsecure || option.AllowInsecure,
	}
	if s.PinnedCertchainSha256 != "" {
		pinnedHash, err := decodePinnedCertChainSHA256(s.PinnedCertchainSha256)
		if err != nil {
			return nil, err
		}
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			if !bytes.Equal(common.GenerateCertChainHash(rawCerts), pinnedHash) {
				return fmt.Errorf("pinned hash of cert chain does not match")
			}
			return nil
		}
	}
	if err := tlscert.ApplyUTLS(tlsConfig, option.TLS); err != nil {
		return nil, err
	}
	var flags protocol.Flags
	if s.QuicV2 {
		flags |= protocol.Flags_Quic_PreferV2
	}
	// Per-link bandwidth and RTT win over the global options.
	rxBytesPerSec, rtt, err := dialer.ResolveQuicRx(s.MaxRx, s.RTT, option)
	if err != nil {
		return nil, err
	}
	if d, err = protocol.NewDialer("juicity", d, protocol.Header{
		ProxyAddress:      net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		QuicRxBytesPerSec: rxBytesPerSec,
		QuicRxRTT:         rtt,
		Feature1:          s.CongestionControl,
		Feature2:          s.Cwnd,
		TlsConfig:         tlsConfig,
		User:              s.User,
		Password:          s.Password,
		Flags:             flags,
		ECH:               dialer.ResolveECH(s.ECH, option),
	}); err != nil {
		return nil, err
	}
	return d, nil
}

func decodePinnedCertChainSHA256(encoded string) ([]byte, error) {
	// A 64-char hex SHA-256 digest is also valid base64 (48 decoded bytes),
	// so check hex first when length matches SHA-256 hex encoding and require
	// exact 32-byte digest length across all encodings.
	if len(encoded) == hex.EncodedLen(sha256.Size) {
		if b, err := hex.DecodeString(encoded); err == nil && len(b) == sha256.Size {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(encoded); err == nil && len(b) == sha256.Size {
			return b, nil
		}
	}
	return nil, fmt.Errorf("failed to decode PinnedCertchainSha256")
}

func ParseJuicityURL(u string) (data *Juicity, err error) {
	t, err := url.Parse(u)
	if err != nil {
		err = fmt.Errorf("invalid juicity format")
		return
	}
	q := t.Query()
	allowInsecure := dialer.ParseAllowInsecure(q)
	sni := q.Get("peer")
	if sni == "" {
		sni = q.Get("sni")
	}
	if sni == "" {
		sni = t.Hostname()
	}
	port, err := strconv.Atoi(t.Port())
	if err != nil {
		return nil, dialer.InvalidParameterErr
	}
	maxRx, err := bandwidth.FromQuery(q, "maxRx", "max_rx")
	if err != nil {
		return nil, dialer.InvalidParameterErr
	}
	rtt, err := dialer.ParseRTT(q)
	if err != nil {
		return nil, err
	}
	echOpts, err := dialer.ParseECH(q)
	if err != nil {
		return nil, err
	}
	password, _ := t.User.Password()
	data = &Juicity{
		Name:                  t.Fragment,
		Server:                t.Hostname(),
		Port:                  port,
		User:                  t.User.Username(),
		Password:              password,
		Sni:                   sni,
		AllowInsecure:         allowInsecure,
		CongestionControl:     q.Get("congestion_control"),
		Cwnd:                  dialer.ParseCWND(q),
		QuicV2:                dialer.QuicV2Requested(q),
		PinnedCertchainSha256: q.Get("pinned_certchain_sha256"),
		MaxRx:                 maxRx,
		RTT:                   rtt,
		Protocol:              "juicity",
		ECH:                   echOpts,
	}
	return data, nil
}

func (t *Juicity) ExportToURL() string {
	u := &url.URL{
		Scheme:   "juicity",
		User:     url.UserPassword(t.User, t.Password),
		Host:     net.JoinHostPort(t.Server, strconv.Itoa(t.Port)),
		Fragment: t.Name,
	}
	q := u.Query()
	if t.AllowInsecure {
		q.Set("allow_insecure", "1")
	}
	common.SetValue(&q, "sni", t.Sni)
	common.SetValue(&q, "congestion_control", t.CongestionControl)
	if t.Cwnd > 0 {
		common.SetValue(&q, "cwnd", strconv.Itoa(t.Cwnd))
	}
	common.SetValue(&q, "pinned_certchain_sha256", t.PinnedCertchainSha256)
	if t.MaxRx > 0 {
		q.Set("maxRx", strconv.FormatUint(t.MaxRx, 10))
	}
	if t.RTT > 0 {
		q.Set("rtt", t.RTT.String())
	}
	if t.QuicV2 {
		common.SetValue(&q, "quic_version", "2")
	}
	dialer.ExportECH(&q, t.ECH)
	u.RawQuery = q.Encode()
	return u.String()
}
