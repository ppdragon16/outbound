package masque

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

func init() {
	dialer.FromLinkRegister("masque", NewMasque)
}

// Masque is the config-level representation of a MASQUE proxy, parsed from a
// masque://[user:pass@]host:port?peer=&insecure=1#name link.
type Masque struct {
	link     string
	Name     string
	Host     string
	Username string
	Password string
	Sni      string
	Insecure bool
	// QuicV2 offers QUIC v2 (RFC 9369) in the first packet.
	QuicV2 bool
	// ZeroRTT sends the first CONNECT / CONNECT-UDP request as QUIC 0-RTT
	// early data on a resumed session (one round trip less on reconnect).
	// Opt-in because early data is replayable.
	ZeroRTT bool
	// CongestionControl is the ?congestion_control= name ("" = BBRv3).
	CongestionControl string
	// Strict makes DialContext wait for the CONNECT response (from ?strict=1),
	// reporting a rejected target as a dial error.
	Strict bool
	// Bandwidth is the Brutal target rate in Mbps (from ?bandwidth=100); it
	// only has an effect with congestion_control=brutal.
	Bandwidth uint64
	// MTU is the QUIC Initial packet size (path MTU budget) from ?mtu=1452.
	// Zero keeps the safe default (1280), which fits every path; set it only
	// when the path is known to carry 1500-byte datagrams.
	MTU int
	// Rotation proactively rotates the active HTTP/3 connection after this
	// duration (from ?rotation= or ?connection_rotation_interval=).
	Rotation time.Duration
	// CapsuleFallback enables RFC 9297 DATAGRAM capsule send fallback (from
	// ?capsule= or ?capsule_fallback=).
	CapsuleFallback bool
	ECH             ech.Options
}

// NewMasque builds a Masque from a link.
func NewMasque(link string) (dialer.Dialer, *dialer.Property, error) {
	scheme, _, ok := strings.Cut(link, "://")
	if !ok || strings.ToLower(scheme) != "masque" {
		return nil, nil, dialer.InvalidParameterErr
	}
	s, err := parseMasqueURL(link)
	if err != nil {
		return nil, nil, err
	}
	return s, &dialer.Property{
		Name:     s.Name,
		Protocol: "masque",
		Address:  s.Host,
		Link:     s.link,
	}, nil
}

func parseMasqueURL(link string) (*Masque, error) {
	u, err := url.Parse(link)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return nil, fmt.Errorf("masque: invalid link: %w", ue.Err)
		}
		return nil, err
	}
	if u.Hostname() == "" {
		return nil, dialer.InvalidParameterErr
	}
	if p, perr := strconv.Atoi(u.Port()); perr != nil || p < 1 || p > 65535 {
		return nil, dialer.InvalidParameterErr
	}
	q := u.Query()
	sni := q.Get("peer")
	if sni == "" {
		sni = q.Get("sni")
	}
	name := u.Fragment
	if name == "" {
		name = "masque"
	}
	echOpts, err := dialer.ParseECH(q)
	if err != nil {
		return nil, err
	}
	var username, password string
	if u.User != nil {
		username = u.User.Username()
		if strings.Contains(username, ":") {
			return nil, dialer.InvalidParameterErr
		}
		password, _ = u.User.Password()
	}
	return &Masque{
		link:              link,
		Name:              name,
		Host:              u.Host,
		Username:          username,
		Password:          password,
		Sni:               sni,
		Insecure:          dialer.ParseAllowInsecure(q),
		QuicV2:            dialer.QuicV2Requested(q),
		ZeroRTT:           protocol.ZeroRTTRequested(q),
		MTU:               mtuRequested(q),
		CongestionControl: strings.ToLower(q.Get("congestion_control")),
		Strict:            strictRequested(q),
		Bandwidth:         bandwidthRequested(q),
		Rotation:          rotationRequested(q),
		CapsuleFallback:   capsuleRequested(q),
		ECH:               echOpts,
	}, nil
}

func rotationRequested(q url.Values) time.Duration {
	v := q.Get("rotation")
	if v == "" {
		v = q.Get("connection_rotation_interval")
	}
	if v == "" {
		return 0
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0
	}
	return d
}

func capsuleRequested(q url.Values) bool {
	v := q.Get("capsule")
	if v == "" {
		v = q.Get("capsule_fallback")
	}
	v = strings.ToLower(v)
	return v == "1" || v == "true" || v == "yes"
}

// bandwidthRequested parses the ?bandwidth= (Mbps) parameter for Brutal.
func bandwidthRequested(q url.Values) uint64 {
	v, _ := strconv.ParseUint(q.Get("bandwidth"), 10, 64)
	return v
}

// strictRequested parses the ?strict=1 flag.
func strictRequested(q url.Values) bool {
	v := strings.ToLower(q.Get("strict"))
	return v == "1" || v == "true" || v == "yes"
}

// mtuRequested parses ?mtu=1452 into an Initial packet size, ignoring values
// quic-go would refuse to use (it clamps to [1200, 65535] anyway, but a silent
// clamp would make the link parameter look effective when it is not).
func mtuRequested(q url.Values) int {
	v := q.Get("mtu")
	if v == "" {
		return 0
	}
	mtu, err := strconv.Atoi(v)
	if err != nil || mtu < 1200 || mtu > 65535 {
		return 0
	}
	return mtu
}

// Dialer builds the runtime dialer, optionally layered on parent.
func (s *Masque) Dialer(option *dialer.ExtraOption, parentDialer netproxy.Dialer) (netproxy.Dialer, error) {
	insecure := s.Insecure
	if option != nil && option.AllowInsecure {
		insecure = true
	}
	d, err := NewDialer(parentDialer, s.Host, s.Sni, insecure, s.QuicV2, s.ZeroRTT, s.MTU, s.CongestionControl, s.Strict, s.Bandwidth)
	if err != nil {
		return nil, err
	}
	if s.Username != "" || s.Password != "" {
		d.SetBasicAuth(s.Username, s.Password)
	}
	if s.Rotation > 0 {
		d.SetConnectionRotation(s.Rotation)
	}
	if s.CapsuleFallback {
		d.SetCapsuleFallback(true)
	}
	if s.ECH.IsEnabled() {
		if err := d.SetECH(dialer.ResolveECH(s.ECH, option)); err != nil {
			return nil, err
		}
	}
	if option != nil && !option.TLS.IsEmpty() {
		if err := d.SetTLS(option.TLS); err != nil {
			return nil, err
		}
	}
	return d, nil
}
