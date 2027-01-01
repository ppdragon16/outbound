package hysteria2

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/common/quicwin"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/protocol/hysteria2/client"
	"github.com/daeuniverse/outbound/protocol/hysteria2/udphop"
)

func init() {
	protocol.Register("hysteria2", NewDialer)
}

// Why Metadata?
type Dialer struct {
	*client.Client
}

// Port hopping callers reach this through the netproxy.Dialer they hold.
var _ interface{ HopPort() bool } = (*Dialer)(nil)

type Feature1 struct {
	BandwidthConfig client.BandwidthConfig
	UDPHopInterval  time.Duration
	ObfsPassword    string
}

func NewDialer(nextDialer netproxy.Dialer, header protocol.Header) (netproxy.Dialer, error) {
	host, port, err := parseServerAddrString(header.ProxyAddress)
	if err != nil {
		return nil, err
	}
	config := &client.Config{
		Auth:       header.User,
		FastOpen:   true,
		NextDialer: nextDialer,
	}
	if header.TlsConfig != nil {
		config.TLSConfig.ServerName = header.TlsConfig.ServerName
		config.TLSConfig.NextProtos = header.TlsConfig.NextProtos
		config.TLSConfig.InsecureSkipVerify = header.TlsConfig.InsecureSkipVerify
		config.TLSConfig.VerifyPeerCertificate = header.TlsConfig.VerifyPeerCertificate
		config.TLSConfig.VerifyConnection = header.TlsConfig.VerifyConnection
		config.TLSConfig.RootCAs = header.TlsConfig.RootCAs
		config.TLSConfig.Certificates = header.TlsConfig.Certificates
	}
	// hysteria2's auth round trip is HTTP/3, and quic-go's http3 dialer refuses
	// multi-version configs, so preferring v2 pins it (no v1 fallback).
	config.QUICConfig.Versions = protocol.QuicVersionsHTTP3(header.Flags)

	if header.SNI != "" {
		config.TLSConfig.ServerName = header.SNI
	} else if config.TLSConfig.ServerName == "" {
		config.TLSConfig.ServerName = host
	}
	echState, err := ech.NewState(header.ECH)
	if err != nil {
		return nil, err
	}
	config.ECH = echState
	if header.Password != "" {
		config.Auth = header.User + ":" + header.Password
	}
	if feature := header.Feature1; feature != nil {
		f, ok := feature.(*Feature1)
		if !ok || f == nil {
			return nil, fmt.Errorf("invalid hysteria2 feature config: %T", feature)
		}
		config.BandwidthConfig = f.BandwidthConfig
		config.UDPHopInterval = f.UDPHopInterval
		config.ObfsPassword = f.ObfsPassword
	}
	// Prefer the header's declared receive bandwidth; fall back to the
	// BandwidthConfig rate for callers that only set the latter.
	rx := header.QuicRxBytesPerSec
	if rx == 0 {
		rx = config.BandwidthConfig.MaxRx
	}
	if rx > 0 {
		win := quicwin.ForRxBytesPerSecWithRTT(rx, header.QuicRxRTT)
		config.QUICConfig.InitialStreamReceiveWindow = win.InitialStream
		config.QUICConfig.MaxStreamReceiveWindow = win.MaxStream
		config.QUICConfig.InitialConnectionReceiveWindow = win.InitialConn
		config.QUICConfig.MaxConnectionReceiveWindow = win.MaxConn
	}

	serverAddr := net.JoinHostPort(host, port)
	portHopping := isPortHoppingPort(port)
	if portHopping {
		config.Addrs, err = udphop.ResolveUDPHopAddrsWithDialer(context.Background(), nextDialer, serverAddr)
	} else {
		config.Addrs, err = direct.ResolveUDPAddrsWithDialer(context.Background(), nextDialer, serverAddr)
	}
	if err != nil {
		return nil, err
	}
	// Let the client refresh the candidate list on later connects instead of
	// dialing this build-time snapshot forever: providers rotate entry IPs
	// and a dead address family (e.g. flaky v6) must heal on the next connect
	// without a daemon restart.
	config.ServerAddr = serverAddr
	config.PortHopping = portHopping

	// Let client.tryHandshake install a fresh initial congestion controller
	// (BBRv3 by default) on a cloned quic.Config per dial attempt so
	// happy-eyeballs candidates, port-hopping retries, and reconnects never
	// share one stateful sender. Brutal (bandwidth pinned by the server's auth
	// response) is still swapped in after the handshake.

	client, err := client.NewClient(config)
	if err != nil {
		return nil, err
	}

	return &Dialer{
		Client: client,
	}, nil
}

// parseServerAddrString parses a server address.
// The address can be "host:port", "host" (port 443), or a bracketed IPv6
// literal without a port. Malformed input is rejected instead of being passed
// on as a host: a leading/trailing bracket or an empty host used to reach the
// QUIC dialer as an unresolvable name and fail much later, and a port of 0
// silently dialled nothing.
func parseServerAddrString(addrStr string) (host, port string, err error) {
	if h, p, splitErr := net.SplitHostPort(addrStr); splitErr == nil {
		if h == "" {
			return "", "", fmt.Errorf("invalid hysteria2 server address %q", addrStr)
		}
		if isPortHoppingPort(p) {
			if udphop.ParsePortUnion(p) == nil {
				return "", "", fmt.Errorf("invalid hysteria2 server address %q", addrStr)
			}
			return h, p, nil
		}
		portNum, convErr := strconv.ParseUint(p, 10, 16)
		if convErr != nil || portNum == 0 {
			return "", "", fmt.Errorf("invalid hysteria2 server address %q", addrStr)
		}
		return h, p, nil
	}
	trimmed := strings.TrimSuffix(strings.TrimPrefix(addrStr, "["), "]")
	if trimmed == "" {
		return "", "", fmt.Errorf("invalid hysteria2 server address %q", addrStr)
	}
	if strings.Contains(trimmed, ":") {
		if ip, ipErr := netip.ParseAddr(trimmed); ipErr != nil || !ip.Is6() {
			return "", "", fmt.Errorf("invalid hysteria2 server address %q", addrStr)
		}
	}
	return trimmed, "443", nil
}

// isPortHoppingPort returns whether the port string is a port hopping port.
// We consider a port string to be a port hopping port if it contains "-" or ",".
func isPortHoppingPort(port string) bool {
	return strings.Contains(port, "-") || strings.Contains(port, ",")
}
