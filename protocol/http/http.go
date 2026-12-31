package http

import (
	"context"
	"encoding/base64"
	"net"
	"net/url"
	"strconv"
	"strings"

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

func NewHTTPProxy(u *url.URL, option *dialer.ExtraOption, parentDialer netproxy.Dialer) (netproxy.Dialer, error) {
	q := u.Query()
	s := &HttpProxy{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: parentDialer,
		},
		Addr: u.Host,
		Path: u.Path,
		Host: q.Get("host"),
	}
	if !strings.HasPrefix(s.Path, "/") {
		s.Path = "/" + s.Path
	}

	if u.User != nil {
		s.HaveAuth = true
		s.Username = u.User.Username()
		s.Password, _ = u.User.Password()
		s.basicAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte(s.Username+":"+s.Password))
	}

	s.transport, _ = strconv.ParseBool(q.Get("transport"))

	if u.Scheme == "https" {
		s.https = true
		s.h2Pool = newH2ConnsPool()
		if wrapped, _ := strconv.ParseBool(q.Get("tlsWrapped")); !wrapped {
			alpn := q.Get("alpn")
			if alpn == "" {
				alpn = "h2,http/1.1"
			}
			echOpts, err := dialer.ParseECH(q)
			if err != nil {
				return nil, err
			}
			tlsConfig := tls2.TLSConfig{
				Host:          u.Host,
				Alpn:          alpn,
				Sni:           q.Get("sni"),
				AllowInsecure: dialer.ParseAllowInsecure(q),
				ECH:           echOpts,
			}
			if s.ParentDialer, err = tlsConfig.Dialer(option, s.ParentDialer); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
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
