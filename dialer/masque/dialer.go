// Package masque exposes the MASQUE proxy client (RFC 9298 CONNECT-UDP over
// HTTP/3 + QUIC datagrams) as a netproxy.Dialer. TCP is tunneled via plain
// HTTP/3 CONNECT, UDP via per-target CONNECT-UDP streams.
package masque

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/common/tlscert"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/direct"
	masque "github.com/daeuniverse/outbound/protocol/masque"
)

// Dialer tunnels traffic through a MASQUE proxy. TCP rides plain HTTP/3
// CONNECT streams; UDP rides per-target CONNECT-UDP streams (RFC 9298) with
// HTTP datagrams (RFC 9297).
type Dialer struct {
	protocol.StatelessDialer
	addr              string
	sni               string
	username          string
	password          string
	allowInsecure     bool
	preferV2          bool
	zeroRTT           bool
	mtu               int
	congestionControl string
	strict            bool
	bandwidth         uint64
	rotationInterval  time.Duration
	capsuleFallback   bool
	echState          *ech.State
	compiledTLS       *tlscert.Compiled

	lifecycleMu sync.Mutex
	mu          sync.Mutex
	ins         *masque.Client
	closed      bool
}

// NewDialer returns a MASQUE dialer. sni is the TLS SNI (empty = proxy
// host); allowInsecure skips certificate verification; preferV2 offers QUIC v2
// (RFC 9369) in the first packet; zeroRTT sends the first request as QUIC 0-RTT
// early data on a resumed session; mtu (0 = safe protocol default) is the QUIC
// Initial packet size, i.e. the path MTU budget.
func NewDialer(parent netproxy.Dialer, addr, sni string, allowInsecure, preferV2, zeroRTT bool, mtu int, congestionControl string, strict bool, bandwidth uint64) (*Dialer, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return nil, fmt.Errorf("masque: invalid proxy address %q", addr)
	}
	if p, perr := strconv.Atoi(portStr); perr != nil || p < 1 || p > 65535 {
		return nil, fmt.Errorf("masque: invalid proxy port %q", portStr)
	}
	return &Dialer{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: parent,
		},
		addr:              addr,
		sni:               sni,
		allowInsecure:     allowInsecure,
		preferV2:          preferV2,
		zeroRTT:           zeroRTT,
		mtu:               mtu,
		congestionControl: congestionControl,
		strict:            strict,
		bandwidth:         bandwidth,
	}, nil
}

// SetBasicAuth attaches HTTP Basic Proxy-Authorization credentials to this
// dialer before the underlying MASQUE client is established.
func (d *Dialer) SetBasicAuth(username, password string) {
	d.mu.Lock()
	d.username = username
	d.password = password
	d.mu.Unlock()
}

// SetConnectionRotation configures proactive HTTP/3 connection rotation on
// this dialer before the underlying MASQUE client is established.
func (d *Dialer) SetConnectionRotation(interval time.Duration) {
	d.mu.Lock()
	d.rotationInterval = interval
	d.mu.Unlock()
}

// SetCapsuleFallback enables or disables RFC 9297 DATAGRAM capsule send
// fallback before the underlying MASQUE client is established.
func (d *Dialer) SetCapsuleFallback(enabled bool) {
	d.mu.Lock()
	d.capsuleFallback = enabled
	d.mu.Unlock()
}

// SetECH validates and attaches ECH options to this dialer before the
// underlying MASQUE client is established, preserving ECH cache across reconnects.
func (d *Dialer) SetECH(opts ech.Options) error {
	state, err := ech.NewState(opts)
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.echState = state
	d.mu.Unlock()
	return nil
}

// SetTLS validates and attaches unified TLS certificate/pin/mTLS/VerifyName options.
func (d *Dialer) SetTLS(opts tlscert.Options) error {
	var compiled *tlscert.Compiled
	if !opts.IsEmpty() {
		var err error
		if compiled, err = tlscert.Compile(opts); err != nil {
			return err
		}
	}
	d.mu.Lock()
	d.compiledTLS = compiled
	d.mu.Unlock()
	return nil
}

// client lazily builds the shared MASQUE client (one H3 connection).
func (d *Dialer) client() (*masque.Client, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, net.ErrClosed
	}
	if d.ins != nil {
		return d.ins, nil
	}
	opts := []masque.Option{masque.WithQuicV2(d.preferV2)}
	if d.ParentDialer != nil {
		opts = append(opts,
			masque.WithPacketConnDialer(d.ParentDialer.ListenPacket),
			masque.WithResolver(func(ctx context.Context, addr string) (*net.UDPAddr, error) {
				return direct.ResolveUDPAddrWithDialer(ctx, d.ParentDialer, addr)
			}),
		)
	}
	if d.compiledTLS != nil {
		opts = append(opts, masque.WithCompiledTLS(d.compiledTLS))
	}
	if d.zeroRTT {
		opts = append(opts, masque.WithZeroRTT())
	}
	if d.mtu > 0 {
		opts = append(opts, masque.WithMTU(d.mtu))
	}
	if d.congestionControl != "" {
		opts = append(opts, masque.WithCongestionControl(d.congestionControl))
	}
	if d.strict {
		opts = append(opts, masque.WithStrictConnect())
	}
	if d.bandwidth > 0 {
		opts = append(opts, masque.WithBandwidth(d.bandwidth))
	}
	if d.echState != nil {
		opts = append(opts, masque.WithECHState(d.echState))
	}
	if d.username != "" || d.password != "" {
		opts = append(opts, masque.WithBasicAuth(d.username, d.password))
	}
	if d.rotationInterval > 0 {
		opts = append(opts, masque.WithConnectionRotation(d.rotationInterval))
	}
	if d.capsuleFallback {
		opts = append(opts, masque.WithCapsuleFallback())
	}
	c, err := masque.NewClient(d.addr, d.sni, d.allowInsecure, opts...)
	if err != nil {
		return nil, err
	}
	d.ins = c
	return c, nil
}

// DialContext supports both "tcp" (CONNECT tunnel) and "udp" (bound
// CONNECT-UDP packet conn), so connectivity checks and UDP relaying work the
// same way they do for the other QUIC outbounds.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	client, err := d.client()
	if err != nil {
		return nil, err
	}
	switch network {
	case "tcp":
		return client.DialContext(ctx, "tcp", address)
	case "udp":
		pc, err := client.ListenPacket(ctx)
		if err != nil {
			return nil, err
		}
		return &netproxy.BindPacketConn{PacketConn: pc, Address: netproxy.NewAddr("udp", address)}, nil
	default:
		return nil, fmt.Errorf("%w: masque+%v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func (d *Dialer) ListenPacket(ctx context.Context, address string) (net.PacketConn, error) {
	client, err := d.client()
	if err != nil {
		return nil, err
	}
	return client.ListenPacket(ctx)
}

// Connect connects the parent dialer (if any) and re-opens this dialer after Disconnect.
func (d *Dialer) Connect() error {
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()
	if d.ParentDialer != nil {
		if err := d.ParentDialer.Connect(); err != nil {
			return err
		}
	}
	d.mu.Lock()
	d.closed = false
	d.mu.Unlock()
	return nil
}

// Disconnect closes the shared MASQUE client (QUIC/H3 connection and underlay
// UDP socket) and forwards Disconnect to the parent dialer if present.
func (d *Dialer) Disconnect() error {
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()
	d.mu.Lock()
	d.closed = true
	ins := d.ins
	d.ins = nil
	d.mu.Unlock()

	var err error
	if ins != nil {
		err = ins.Close()
	}
	if d.ParentDialer != nil {
		if perr := d.ParentDialer.Disconnect(); err == nil {
			err = perr
		}
	}
	return err
}

// Alive reports whether this dialer and its parent (if any) are still usable.
func (d *Dialer) Alive() bool {
	d.mu.Lock()
	closed := d.closed
	ins := d.ins
	d.mu.Unlock()
	if closed {
		return false
	}
	if ins != nil && !ins.Alive() {
		return false
	}
	if d.ParentDialer != nil {
		return d.ParentDialer.Alive()
	}
	return true
}
