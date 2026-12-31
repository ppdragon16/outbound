package shadowsocksr

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/transport/shadowsocksr/obfs"
	"github.com/daeuniverse/outbound/transport/shadowsocksr/proto"
)

func init() {
	dialer.FromLinkRegister("shadowsocksr", NewShadowsocksR)
	dialer.FromLinkRegister("ssr", NewShadowsocksR)
}

type ShadowsocksR struct {
	Name       string `json:"name"`
	Server     string `json:"server"`
	Port       int    `json:"port"`
	Password   string `json:"password"`
	Cipher     string `json:"cipher"`
	Proto      string `json:"proto"`
	ProtoParam string `json:"protoParam"`
	Obfs       string `json:"obfs"`
	ObfsParam  string `json:"obfsParam"`
	Protocol   string `json:"protocol"`
}

func NewShadowsocksR(link string) (dialer.Dialer, *dialer.Property, error) {
	if len(link) < len("ssr://") {
		return nil, nil, fmt.Errorf("%w: unrecognized ssr address", dialer.InvalidParameterErr)
	}
	s, err := ParseSSRURL(link)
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

func (s *ShadowsocksR) Dialer(option *dialer.ExtraOption, parentDialer netproxy.Dialer) (netproxy.Dialer, error) {
	if s.Port < 1 || s.Port > 65535 {
		return nil, fmt.Errorf("%w: invalid ssr port %d", dialer.InvalidParameterErr, s.Port)
	}
	if proto.NewProtocol(s.Proto) == nil {
		return nil, fmt.Errorf("unsupported ssr protocol: %s", s.Proto)
	}
	d := parentDialer
	obfsDialer, err := obfs.NewDialer(d, &obfs.ObfsParam{
		ObfsHost:  s.Server,
		ObfsPort:  uint16(s.Port),
		Obfs:      s.Obfs,
		ObfsParam: s.ObfsParam,
	})
	if err != nil {
		return nil, err
	}
	d = obfsDialer
	d, err = protocol.NewDialer("shadowsocks_stream", d, protocol.Header{
		ProxyAddress: net.JoinHostPort(s.Server, strconv.Itoa(s.Port)),
		Cipher:       strings.ToLower(s.Cipher),
		Password:     s.Password,
	})
	if err != nil {
		return nil, err
	}
	d = &proto.Dialer{
		NextDialer:    d,
		Protocol:      s.Proto,
		ProtocolParam: s.ProtoParam,
		ObfsOverhead:  obfsDialer.ObfsOverhead(),
	}

	return d, nil
}

func ParseSSRURL(u string) (data *ShadowsocksR, err error) {
	// parse attempts to parse ss:// links
	parse := func(content string) (v ShadowsocksR, ok bool) {
		head, queryStr, hasQuery := strings.Cut(content, "/?")
		if !hasQuery {
			if !strings.Contains(content, ":") {
				return v, false
			}
			head = content
		}
		pre := strings.Split(head, ":")
		if len(pre) > 6 {
			//if the length is more than 6, it means that the host contains the characters:,
			//re-merge the first few groups into the host
			pre[len(pre)-6] = strings.Join(pre[:len(pre)-5], ":")
			pre = pre[len(pre)-6:]
		} else if len(pre) < 6 {
			return v, false
		}
		var q url.Values
		if queryStr != "" {
			var err error
			q, err = url.ParseQuery(queryStr)
			if err != nil {
				return v, false
			}
		}
		pswd, _ := common.Base64UrlDecode(pre[5])
		add := strings.TrimSuffix(strings.TrimPrefix(pre[0], "["), "]")
		remarks, _ := common.Base64UrlDecode(q.Get("remarks"))
		protoparam, _ := common.Base64UrlDecode(q.Get("protoparam"))
		obfsparam, _ := common.Base64UrlDecode(q.Get("obfsparam"))
		port, err := strconv.Atoi(pre[1])
		if err != nil || add == "" || port < 1 || port > 65535 {
			return v, false
		}
		v = ShadowsocksR{
			Name:       remarks,
			Server:     add,
			Port:       port,
			Password:   pswd,
			Cipher:     strings.ToLower(pre[3]),
			Proto:      pre[2],
			ProtoParam: protoparam,
			Obfs:       pre[4],
			ObfsParam:  obfsparam,
			Protocol:   "shadowsocksr",
		}
		return v, true
	}
	_, content, hasScheme := strings.Cut(u, "://")
	if !hasScheme {
		return nil, fmt.Errorf("%w: unrecognized ssr address", dialer.InvalidParameterErr)
	}
	var (
		info ShadowsocksR
		ok   bool
	)
	// try parsing the ssr:// link, if it fails, base64 decode first
	if info, ok = parse(content); !ok {
		// perform base64 decoding and parse again
		content, err = common.Base64StdDecode(content)
		if err != nil {
			content, err = common.Base64UrlDecode(content)
			if err != nil {
				return
			}
		}
		info, ok = parse(content)
	}
	if !ok {
		err = fmt.Errorf("%w: unrecognized ssr address", dialer.InvalidParameterErr)
		return
	}
	return &info, nil
}

func (s *ShadowsocksR) ExportToURL() string {
	/* ssr://server:port:proto:method:obfs:URLBASE64(password)/?remarks=URLBASE64(remarks)&protoparam=URLBASE64(protoparam)&obfsparam=URLBASE64(obfsparam)) */
	buf := make([]byte, 0, 128+len(s.Password)+len(s.Name)+len(s.ProtoParam)+len(s.ObfsParam))
	buf = append(buf, net.JoinHostPort(s.Server, strconv.Itoa(s.Port))...)
	buf = append(buf, ':')
	buf = append(buf, s.Proto...)
	buf = append(buf, ':')
	buf = append(buf, s.Cipher...)
	buf = append(buf, ':')
	buf = append(buf, s.Obfs...)
	buf = append(buf, ':')
	buf = base64.RawURLEncoding.AppendEncode(buf, []byte(s.Password))
	buf = append(buf, "/?remarks="...)
	buf = base64.RawURLEncoding.AppendEncode(buf, []byte(s.Name))
	buf = append(buf, "&protoparam="...)
	buf = base64.RawURLEncoding.AppendEncode(buf, []byte(s.ProtoParam))
	buf = append(buf, "&obfsparam="...)
	buf = base64.RawURLEncoding.AppendEncode(buf, []byte(s.ObfsParam))
	out := make([]byte, 0, 6+base64.RawURLEncoding.EncodedLen(len(buf)))
	out = append(out, "ssr://"...)
	out = base64.RawURLEncoding.AppendEncode(out, buf)
	return string(out)
}
