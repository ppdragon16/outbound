package trojanc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/socks5"
)

func init() {
	protocol.Register("trojanc", NewDialer)
}

type Dialer struct {
	protocol.StatelessDialer
	proxyAddress string
	// Pre-computed hex-encoded SHA224 hash (56 bytes)
	hexPassword []byte
}

func NewDialer(parentDialer netproxy.Dialer, header protocol.Header) (netproxy.Dialer, error) {
	// Pre-calculate Trojan password hash (SHA224 hex string)
	// Trojan standard uses sha224(password) -> hex string
	h := sha256.New224()
	h.Write([]byte(header.Password))
	passHash := hex.EncodeToString(h.Sum(nil))

	return &Dialer{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: parentDialer,
		},
		proxyAddress: header.ProxyAddress,
		hexPassword:  []byte(passHash), // Store as []byte to avoid string-to-slice conversion later
	}, nil
}

func (d *Dialer) dialPacketConn(ctx context.Context, addr string) (*PacketConn, error) {
	addressInfo, err := socks5.AddressFromString(addr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse address: %w", err)
	}
	conn, err := d.ParentDialer.DialContext(ctx, "tcp", d.proxyAddress)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to proxy: %w", err)
	}
	tcpConn := NewConn(conn, addressInfo, "udp", d.hexPassword)
	return &PacketConn{Conn: tcpConn}, nil
}

func (d *Dialer) DialContext(ctx context.Context, network string, addr string) (net.Conn, error) {
	switch network {
	case "tcp":
		// 1. Prepare address metadata
		addressInfo, err := socks5.AddressFromString(addr)
		if err != nil {
			return nil, fmt.Errorf("failed to parse address: %w", err)
		}

		// 2. Dial the proxy server (usually TLS over TCP)
		conn, err := d.ParentDialer.DialContext(ctx, "tcp", d.proxyAddress)
		if err != nil {
			return nil, fmt.Errorf("failed to connect to proxy: %w", err)
		}

		// 3. Wrap with Trojan protocol.
		// Note: Pass hexPassword directly to avoid re-hashing.
		return NewConn(conn, addressInfo, network, d.hexPassword), nil
	case "udp":
		pc, err := d.dialPacketConn(ctx, addr)
		if err != nil {
			return nil, err
		}
		return &netproxy.BindPacketConn{
			PacketConn: pc,
			Address:    netproxy.NewAddr("udp", addr),
		}, nil
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func (d *Dialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	// Return *PacketConn directly (not wrapped in BindPacketConn) so callers
	// can use the zero-allocation AddrPortPacketConn fast path.
	return d.dialPacketConn(ctx, addr)
}
