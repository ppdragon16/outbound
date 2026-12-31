package http

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/http"
)

func init() {
	dialer.FromLinkRegister("http", NewHTTP)
	dialer.FromLinkRegister("https", NewHTTP)
}

type HTTP struct {
	Name          string      `json:"name"`
	Server        string      `json:"server"`
	Port          int         `json:"port"`
	Username      string      `json:"username"`
	Password      string      `json:"password"`
	SNI           string      `json:"sni"`
	Protocol      string      `json:"protocol"`
	AllowInsecure bool        `json:"allowInsecure"`
	ECH           ech.Options `json:"ech,omitzero"`
}

func NewHTTP(link string) (dialer.Dialer, *dialer.Property, error) {
	s, err := ParseHTTPURL(link)
	if err != nil {
		if errors.Is(err, dialer.InvalidParameterErr) {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("%w: %v", dialer.InvalidParameterErr, err)
	}
	return s, &dialer.Property{
		Name:     s.Name,
		Address:  net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		Protocol: s.Protocol,
		Link:     s.ExportToURL(),
	}, nil
}

func ParseHTTPURL(link string) (data *HTTP, err error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", dialer.InvalidParameterErr, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%w: unsupported scheme %q", dialer.InvalidParameterErr, u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("%w: empty http proxy host", dialer.InvalidParameterErr)
	}
	pwd, _ := u.User.Password()
	strPort := u.Port()
	if strPort == "" {
		if u.Scheme == "http" {
			strPort = "80"
		} else if u.Scheme == "https" {
			strPort = "443"
		}
	}
	port, err := strconv.Atoi(strPort)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("%w: invalid port %q", dialer.InvalidParameterErr, strPort)
	}
	q := u.Query()
	echOpts, err := dialer.ParseECH(q)
	if err != nil {
		return nil, err
	}
	return &HTTP{
		Name:          u.Fragment,
		Server:        u.Hostname(),
		Port:          port,
		Username:      u.User.Username(),
		Password:      pwd,
		SNI:           dialer.FirstNonEmptyQuery(q, "peer", "sni"),
		Protocol:      u.Scheme,
		AllowInsecure: dialer.ParseAllowInsecure(q),
		ECH:           echOpts,
	}, nil
}

func (s *HTTP) Dialer(option *dialer.ExtraOption, parentDialer netproxy.Dialer) (netproxy.Dialer, error) {
	return http.NewFromConfig(http.Config{
		Addr:          net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		HTTPS:         s.Protocol == "https",
		SNI:           s.SNI,
		AllowInsecure: s.AllowInsecure,
		Username:      s.Username,
		Password:      s.Password,
		ECH:           s.ECH,
	}, option, parentDialer)
}

func (s *HTTP) URL() url.URL {
	u := url.URL{
		Scheme:   s.Protocol,
		Host:     net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		Fragment: s.Name,
	}
	q := url.Values{}
	if s.SNI != "" {
		q.Set("sni", s.SNI)
	}
	if s.AllowInsecure || s.SNI != "" {
		q.Set("allowInsecure", common.BoolToString(s.AllowInsecure))
	}
	dialer.ExportECH(&q, s.ECH)
	if len(q) > 0 {
		u.RawQuery = q.Encode()
	}
	if s.Username != "" || s.Password != "" {
		if s.Password != "" {
			u.User = url.UserPassword(s.Username, s.Password)
		} else {
			u.User = url.User(s.Username)
		}
	}
	return u
}

func (s *HTTP) ExportToURL() string {
	u := s.URL()
	return u.String()
}
