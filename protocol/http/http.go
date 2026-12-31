package http

import (
	"context"
	"encoding/base64"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pkg/oops"
	"github.com/daeuniverse/outbound/protocol"
	tls2 "github.com/daeuniverse/outbound/transport/tls"
)

// HttpProxy is an HTTP/HTTPS proxy.
type HttpProxy struct {
	protocol.StatelessDialer
	https     bool
	transport bool
	h2Pool    *h2ConnsPool
	Addr      string
	Host      string
	Path      string
	HaveAuth  bool
	Username  string
	Password  string
	basicAuth string
}

// Config carries structured settings for NewFromConfig without URL encoding.
type Config struct {
	Addr          string
	HTTPS         bool
	TLSWrapped    bool
	Transport     bool
	Host          string
	Path          string
	SNI           string
	ALPN          string
	AllowInsecure bool
	Username      string
	Password      string
	ECH           ech.Options
}

// NewFromConfig constructs an HttpProxy directly from structured config.
func NewFromConfig(cfg Config, option *dialer.ExtraOption, parentDialer netproxy.Dialer) (netproxy.Dialer, error) {
	s := &HttpProxy{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: parentDialer,
		},
		Addr:      cfg.Addr,
		Path:      cfg.Path,
		Host:      cfg.Host,
		transport: cfg.Transport,
	}
	if !strings.HasPrefix(s.Path, "/") {
		s.Path = "/" + s.Path
	}
	if cfg.Username != "" || cfg.Password != "" {
		s.HaveAuth = true
		s.Username = cfg.Username
		s.Password = cfg.Password
		s.basicAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte(s.Username+":"+s.Password))
	}
	if cfg.HTTPS {
		s.https = true
		s.h2Pool = newH2ConnsPool()
		if !cfg.TLSWrapped {
			alpn := cfg.ALPN
			if alpn == "" {
				alpn = "h2,http/1.1"
			}
			tlsConfig := tls2.TLSConfig{
				Host:          cfg.Addr,
				Alpn:          alpn,
				Sni:           cfg.SNI,
				AllowInsecure: cfg.AllowInsecure,
				ECH:           cfg.ECH,
			}
			var err error
			if s.ParentDialer, err = tlsConfig.Dialer(option, s.ParentDialer); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
}

func NewHTTPProxy(u *url.URL, option *dialer.ExtraOption, parentDialer netproxy.Dialer) (netproxy.Dialer, error) {
	q := u.Query()
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	transport, _ := strconv.ParseBool(q.Get("transport"))
	tlsWrapped, _ := strconv.ParseBool(q.Get("tlsWrapped"))
	var echOpts ech.Options
	var err error
	if u.Scheme == "https" && !tlsWrapped {
		echOpts, err = dialer.ParseECH(q)
		if err != nil {
			return nil, err
		}
	}
	return NewFromConfig(Config{
		Addr:          u.Host,
		HTTPS:         u.Scheme == "https",
		TLSWrapped:    tlsWrapped,
		Transport:     transport,
		Host:          q.Get("host"),
		Path:          u.Path,
		SNI:           q.Get("sni"),
		ALPN:          q.Get("alpn"),
		AllowInsecure: dialer.ParseAllowInsecure(q),
		Username:      user,
		Password:      pass,
		ECH:           echOpts,
	}, option, parentDialer)
}

func (s *HttpProxy) Connect() error {
	if s.h2Pool != nil {
		s.h2Pool.Reset()
	}
	return s.StatelessDialer.Connect()
}

func (s *HttpProxy) Disconnect() error {
	var poolErr error
	if s.h2Pool != nil {
		poolErr = s.h2Pool.Close()
	}
	err := s.StatelessDialer.Disconnect()
	if err != nil {
		return err
	}
	return poolErr
}

func (s *HttpProxy) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp":
		return NewConn(s.ParentDialer, s, addr, network), nil
	default:
		return nil, oops.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func (s *HttpProxy) ListenPacket(ctx context.Context, network string) (net.PacketConn, error) {
	return nil, oops.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
}
