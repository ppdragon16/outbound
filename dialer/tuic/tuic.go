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
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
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
	RTT          time.Duration
	Alpn         []string
	Protocol     string
	UdpRelayMode string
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
	rxBytesPerSec := s.MaxRx
	if rxBytesPerSec == 0 && option.BandwidthMaxRx != "" {
		rxBytesPerSec, err = bandwidth.Parse(option.BandwidthMaxRx)
		if err != nil {
			return nil, fmt.Errorf("invalid bandwidth value for MaxRx: %w", err)
		}
	}
	rtt := s.RTT
	if rtt == 0 {
		rtt = option.BandwidthRTT
	}
	if d, err = protocol.NewDialer("tuic", d, protocol.Header{
		ProxyAddress:      net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		QuicRxBytesPerSec: rxBytesPerSec,
		QuicRxRTT:         rtt,
		Feature1:          s.CongestionControl,
		Feature2:          s.Cwnd,
		TlsConfig: &utls.Config{
			NextProtos:         s.Alpn,
			MinVersion:         utls.VersionTLS13,
			ServerName:         s.Sni,
			InsecureSkipVerify: s.AllowInsecure || option.AllowInsecure,
		},
		User:     s.User,
		Password: s.Password,
		Flags:    flags,
	}); err != nil {
		return nil, err
	}
	return d, nil
}

// QuicV2Requested reports whether a link asks for QUIC v2 (RFC 9369) in the
// first packet via ?quic_version=2 (or the quicv2=1 alias).
func QuicV2Requested(q url.Values) bool {
	v := q.Get("quic_version")
	if v == "" {
		v = q.Get("quic-version")
	}
	return v == "2" || v == "v2" || q.Get("quicv2") == "1"
}

func ParseTuicURL(u string) (data *Tuic, err error) {
	//trojan://password@server:port#escape(remarks)
	t, err := url.Parse(u)
	if err != nil {
		err = fmt.Errorf("invalid trojan format")
		return
	}
	var alpn []string
	if t.Query().Has("alpn") {
		alpn = strings.Split(t.Query().Get("alpn"), ",")
		for i := range alpn {
			alpn[i] = strings.TrimSpace(alpn[i])
		}
	}
	allowInsecure, _ := strconv.ParseBool(t.Query().Get("allowInsecure"))
	if !allowInsecure {
		allowInsecure, _ = strconv.ParseBool(t.Query().Get("allow_insecure"))
	}
	if !allowInsecure {
		allowInsecure, _ = strconv.ParseBool(t.Query().Get("allowinsecure"))
	}
	if !allowInsecure {
		allowInsecure, _ = strconv.ParseBool(t.Query().Get("skipVerify"))
	}
	if !allowInsecure {
		allowInsecure, _ = strconv.ParseBool(t.Query().Get("insecure"))
	}
	sni := t.Query().Get("peer")
	if sni == "" {
		sni = t.Query().Get("sni")
	}
	if sni == "" {
		sni = t.Hostname()
	}
	disableSni, _ := strconv.ParseBool(t.Query().Get("disable_sni"))
	if disableSni {
		sni = ""
		allowInsecure = true
	}
	port, err := strconv.Atoi(t.Port())
	if err != nil {
		return nil, dialer.InvalidParameterErr
	}
	maxRx, err := bandwidth.FromQuery(t.Query(), "maxRx", "max_rx")
	if err != nil {
		return nil, dialer.InvalidParameterErr
	}
	var rtt time.Duration
	if v := t.Query().Get("rtt"); v != "" {
		rtt, err = time.ParseDuration(v)
		if err != nil || rtt <= 0 {
			return nil, dialer.InvalidParameterErr
		}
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
		CongestionControl: t.Query().Get("congestion_control"),
		QuicV2:            QuicV2Requested(t.Query()),
		ZeroRTT:           protocol.ZeroRTTRequested(t.Query()),
		Cwnd:              cwndFromQuery(t),
		MaxRx:             maxRx,
		RTT:               rtt,
		Alpn:              alpn,
		UdpRelayMode:      strings.ToLower(t.Query().Get("udp_relay_mode")),
		Protocol:          "tuic",
	}
	return data, nil
}

// cwndFromQuery parses the "cwnd" query parameter. Negative values are
// treated as unset so a malformed link degrades to the default congestion
// controller instead of panicking downstream.
func cwndFromQuery(u *url.URL) int {
	cwnd, err := strconv.Atoi(u.Query().Get("cwnd"))
	if err != nil || cwnd < 0 {
		return 0
	}
	return cwnd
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
	if t.QuicV2 {
		common.SetValue(&q, "quic_version", "2")
	}
	if t.ZeroRTT {
		common.SetValue(&q, "zero_rtt", "1")
	}

	u.RawQuery = q.Encode()
	return u.String()
}
