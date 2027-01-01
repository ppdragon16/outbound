package tuic

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/common/bandwidth"
	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/common/tlscert"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/uot"
)

func init() {
	dialer.FromLinkRegister("tuic", NewTuic)
}

type Tuic struct {
	Name              string
	Server            string
	Port              int
	User              string
	Password          string
	Sni               string
	AllowInsecure     bool
	DisableSni        bool
	CongestionControl string
	// QuicV2 offers QUIC v2 (RFC 9369) in the first packet.
	QuicV2 bool
	// ZeroRTT keeps a TLS session cache and resumes connections (the server
	// needs zero_rtt_handshake). Opt-in because 0-RTT data is replayable.
	ZeroRTT bool
	// Cwnd is the congestion_control parameter: for "brutal" it carries the
	// target bandwidth in bytes per second (community convention, matching
	// sing-box and the tuic brutal forks).
	Cwnd int
	// MaxRx is the link's declared receive bandwidth (bytes/s) from ?maxRx=,
	// used to size the QUIC receive windows; 0 means "use the global option".
	MaxRx uint64
	// RTT overrides the global RTT assumption used for window sizing.
	RTT           time.Duration
	Alpn          []string
	Protocol      string
	UdpRelayMode  string
	UDPOverStream bool
	ECH           ech.Options
}

func NewTuic(link string) (dialer.Dialer, *dialer.Property, error) {
	s, err := ParseTuicURL(link)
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

func (s *Tuic) Dialer(option *dialer.ExtraOption, parentDialer netproxy.Dialer) (netproxy.Dialer, error) {
	if option == nil {
		option = &dialer.ExtraOption{}
	}
	d := parentDialer
	var err error
	var flags protocol.Flags
	if s.UdpRelayMode == "quic" {
		flags |= protocol.Flags_Tuic_UdpRelayModeQuic
	}
	if s.QuicV2 {
		flags |= protocol.Flags_Quic_PreferV2
	}
	if s.ZeroRTT {
		flags |= protocol.Flags_Quic_ZeroRTT
	}
	// Per-link bandwidth and RTT win over the global options.
	rxBytesPerSec, rtt, err := dialer.ResolveQuicRx(s.MaxRx, s.RTT, option)
	if err != nil {
		return nil, err
	}
	sni := s.Sni
	insecure := s.AllowInsecure || option.AllowInsecure
	if s.DisableSni {
		sni = ""
		if strings.TrimSpace(option.TLS.VerifyName) == "" && option.TLS.CertPinSHA256 == "" && option.TLS.SPKIPinSHA256 == "" {
			insecure = true
		}
	}
	tlsCfg := &utls.Config{
		NextProtos:         s.Alpn,
		MinVersion:         utls.VersionTLS13,
		ServerName:         sni,
		InsecureSkipVerify: insecure,
	}
	if err := tlscert.ApplyUTLS(tlsCfg, option.TLS); err != nil {
		return nil, err
	}
	if d, err = protocol.NewDialer("tuic", d, protocol.Header{
		ProxyAddress:      net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		QuicRxBytesPerSec: rxBytesPerSec,
		QuicRxRTT:         rtt,
		Feature1:          s.CongestionControl,
		Feature2:          s.Cwnd,
		TlsConfig:         tlsCfg,
		User:              s.User,
		Password:          s.Password,
		Flags:             flags,
		ECH:               dialer.ResolveECH(s.ECH, option),
	}); err != nil {
		return nil, err
	}
	if s.UDPOverStream {
		return uot.WrapDialer(d), nil
	}
	return d, nil
}

func ParseTuicURL(u string) (data *Tuic, err error) {
	//tuic://uuid:password@server:port#escape(remarks)
	t, err := url.Parse(u)
	if err != nil {
		err = fmt.Errorf("invalid tuic format")
		return
	}
	q := t.Query()
	alpn := dialer.ParseALPN(q)
	allowInsecure := dialer.ParseAllowInsecure(q)
	sni := q.Get("peer")
	if sni == "" {
		sni = q.Get("sni")
	}
	if sni == "" {
		sni = t.Hostname()
	}
	disableSni, _ := strconv.ParseBool(q.Get("disable_sni"))
	if disableSni {
		sni = ""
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
	data = &Tuic{
		Name:              t.Fragment,
		Server:            t.Hostname(),
		Port:              port,
		User:              t.User.Username(),
		Password:          password,
		Sni:               sni,
		AllowInsecure:     allowInsecure,
		DisableSni:        disableSni,
		CongestionControl: q.Get("congestion_control"),
		QuicV2:            dialer.QuicV2Requested(q),
		ZeroRTT:           protocol.ZeroRTTRequested(q),
		Cwnd:              dialer.ParseCWND(q),
		MaxRx:             maxRx,
		RTT:               rtt,
		Alpn:              alpn,
		UdpRelayMode:      strings.ToLower(q.Get("udp_relay_mode")),
		UDPOverStream:     dialer.ParseBoolQuery(q, "udp_over_stream", "udp-over-stream", "uos"),
		Protocol:          "tuic",
		ECH:               echOpts,
	}
	return data, nil
}

func (t *Tuic) ExportToURL() string {
	u := &url.URL{
		Scheme:   "tuic",
		User:     url.UserPassword(t.User, t.Password),
		Host:     net.JoinHostPort(t.Server, strconv.Itoa(t.Port)),
		Fragment: t.Name,
	}
	q := u.Query()
	if t.AllowInsecure {
		q.Set("allow_insecure", "1")
	}
	common.SetValue(&q, "sni", t.Sni)
	if t.DisableSni {
		common.SetValue(&q, "disable_sni", "1")
	}
	if t.CongestionControl != "" {
		common.SetValue(&q, "congestion_control", t.CongestionControl)
	}
	if t.Cwnd > 0 {
		common.SetValue(&q, "cwnd", strconv.Itoa(t.Cwnd))
	}
	if t.MaxRx > 0 {
		q.Set("maxRx", strconv.FormatUint(t.MaxRx, 10))
	}
	if t.RTT > 0 {
		q.Set("rtt", t.RTT.String())
	}
	if len(t.Alpn) > 0 {
		common.SetValue(&q, "alpn", strings.Join(t.Alpn, ","))
	}
	if t.UdpRelayMode != "" {
		common.SetValue(&q, "udp_relay_mode", t.UdpRelayMode)
	}
	if t.UDPOverStream {
		common.SetValue(&q, "udp_over_stream", "1")
	}
	if t.QuicV2 {
		common.SetValue(&q, "quic_version", "2")
	}
	if t.ZeroRTT {
		common.SetValue(&q, "zero_rtt", "1")
	}
	dialer.ExportECH(&q, t.ECH)

	u.RawQuery = q.Encode()
	return u.String()
}
