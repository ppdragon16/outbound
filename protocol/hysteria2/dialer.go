package hysteria2

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/daeuniverse/outbound/common/quicwin"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/protocol/hysteria2/client"
	"github.com/daeuniverse/outbound/protocol/hysteria2/udphop"
	"github.com/daeuniverse/outbound/protocol/tuic/congestion"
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
		TLSConfig: utls.Config{
			ServerName:            header.TlsConfig.ServerName,
			InsecureSkipVerify:    header.TlsConfig.InsecureSkipVerify,
			VerifyPeerCertificate: header.TlsConfig.VerifyPeerCertificate,
			RootCAs:               header.TlsConfig.RootCAs,
		},
		Auth:       header.User,
		FastOpen:   true,
		NextDialer: nextDialer,
	}
	// hysteria2's auth round trip is HTTP/3, and quic-go's http3 dialer refuses
	// multi-version configs, so preferring v2 pins it (no v1 fallback).
	config.QUICConfig.Versions = protocol.QuicVersionsHTTP3(header.Flags)

	if header.SNI == "" {
		config.TLSConfig.ServerName = host
	}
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
		config.Addrs, err = udphop.ResolveUDPHopAddrs(serverAddr)
	} else {
		config.Addrs, err = direct.ResolveUDPAddrs(serverAddr)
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

	// Install the default congestion controller (BBRv3) at dial time. The
	// previous flow let the connection start with a throwaway CUBIC sender
	// and then swapped controllers after the handshake, while the receive
	// path was live (a data race, plus a few RTTs on the wrong controller).
	// brutal - bandwidth pinned by the server's auth response - is the only
	// controller still installed after the handshake.
	config.QUICConfig.InitialCongestionControl = congestion.NewInitialSender("", ccPacketSizeAddr(host))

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
		portNum, convErr := strconv.ParseUint(p, 10, 16)
		if convErr != nil || portNum == 0 {
			return "", "", fmt.Errorf("invalid hysteria2 server address %q", addrStr)
		}
		if h == "" {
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

// ccPacketSizeAddr gives a congestion controller an address to derive its
// initial packet size from: an IP literal keeps its address family, while a
// hostname yields nil, which the helper treats as the conservative minimum.
func ccPacketSizeAddr(host string) net.Addr {
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip}
	}
	return nil
}
