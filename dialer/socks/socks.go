package socks

import (
	"fmt"

	"net"
	"net/url"
	"strconv"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/socks5"
	"github.com/daeuniverse/outbound/protocol/uot"
	"github.com/daeuniverse/outbound/transport/smux"
)

func init() {
	dialer.FromLinkRegister("socks", NewSocks) // socks -> socks5
	//dialer.FromLinkRegister("socks4", NewSocks)
	//dialer.FromLinkRegister("socks4a", NewSocks)
	dialer.FromLinkRegister("socks5", NewSocks)
}

type Socks struct {
	Name     string             `json:"name"`
	Server   string             `json:"server"`
	Port     int                `json:"port"`
	Username string             `json:"username"`
	Password string             `json:"password"`
	Protocol string             `json:"protocol"`
	UoT      bool               `json:"uot,omitempty"`
	Smux     dialer.SmuxOptions `json:"smux,omitzero"`
}

func NewSocks(link string) (dialer.Dialer, *dialer.Property, error) {
	s, err := ParseSocksURL(link)
	if err != nil {
		return nil, nil, err
	}
	return s, &dialer.Property{
		Name:     s.Name,
		Address:  net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		Protocol: s.Protocol,
		Link:     link,
	}, nil
}

func (s *Socks) Dialer(option *dialer.ExtraOption, parentDialer netproxy.Dialer) (netproxy.Dialer, error) {
	switch s.Protocol {
	case "", "socks", "socks5":
		var d netproxy.Dialer = socks5.New(parentDialer, net.JoinHostPort(s.Server, strconv.Itoa(s.Port)), s.Username, s.Password) // Socks5 Proxy supports full-cone.
		var err error
		if s.Smux.Enabled {
			if d, err = smux.New(d, s.Smux); err != nil {
				return nil, err
			}
		} else if s.UoT {
			return uot.WrapDialer(d), nil
		}
		return d, nil
	//case "socks4", "socks4a":
	//	d, err := socks4.NewSocks4Dialer(link, &proxy.Direct{})
	//	if err != nil {
	//		return nil, err
	//	}
	//	return dialer.NewDialer(d, false, s.Name, s.Protocol, link), nil
	default:
		return nil, fmt.Errorf("unexpected protocol: %v", s.Protocol)
	}
}

func ParseSocksURL(link string) (data *Socks, err error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, dialer.InvalidParameterErr
	}
	pwd, _ := u.User.Password()
	strPort := u.Port()
	port, err := strconv.Atoi(strPort)
	if err != nil {
		return nil, err
	}
	// socks -> socks5
	if u.Scheme == "socks" {
		u.Scheme = "socks5"
	}
	q := u.Query()
	smuxOpts, err := dialer.ParseSmux(q, true)
	if err != nil {
		return nil, err
	}
	return &Socks{
		Name:     u.Fragment,
		Server:   u.Hostname(),
		Port:     port,
		Username: u.User.Username(),
		Password: pwd,
		Protocol: u.Scheme,
		UoT:      dialer.ParseBoolQuery(q, "uot", "udp_over_tcp", "udp-over-tcp"),
		Smux:     smuxOpts,
	}, nil
}

func (s *Socks) ExportToURL() string {
	var user *url.Userinfo
	if s.Password != "" {
		user = url.UserPassword(s.Username, s.Password)
	} else if s.Username != "" {
		user = url.User(s.Username)
	}
	u := url.URL{
		Scheme:   s.Protocol,
		User:     user,
		Host:     net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		Fragment: s.Name,
	}
	q := url.Values{}
	if s.UoT {
		q.Set("uot", "1")
	}
	dialer.ExportSmux(&q, s.Smux)
	if len(q) > 0 {
		u.RawQuery = q.Encode()
	}
	return u.String()
}
