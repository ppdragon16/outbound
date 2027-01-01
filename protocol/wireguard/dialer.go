package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/wireguard/netstack"
)

func init() {
	protocol.Register("wireguard", NewDialer)
}

// Dialer implements netproxy.Dialer over a userspace WireGuard Device.
type Dialer struct {
	cfg          Config
	parentDialer netproxy.Dialer

	lifecycleMu sync.Mutex
	dev         *Device
	closed      bool
}

// NewDialer constructs a WireGuard netproxy.Dialer from header.Feature1 (*Config).
func NewDialer(parentDialer netproxy.Dialer, header protocol.Header) (netproxy.Dialer, error) {
	cfg, ok := header.Feature1.(*Config)
	if !ok || cfg == nil {
		return nil, fmt.Errorf("wireguard: invalid feature config %T", header.Feature1)
	}
	// Validate eagerly by constructing and leaving stopped until first dial.
	dev, err := NewDevice(*cfg, parentDialer)
	if err != nil {
		return nil, err
	}
	return &Dialer{
		cfg:          *cfg,
		parentDialer: parentDialer,
		dev:          dev,
	}, nil
}

// Device returns the active Device (for diagnostics/tests).
func (d *Dialer) Device() *Device {
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()
	return d.dev
}

func (d *Dialer) ensureStarted(ctx context.Context) (*Device, error) {
	d.lifecycleMu.Lock()
	if d.closed {
		d.lifecycleMu.Unlock()
		return nil, net.ErrClosed
	}
	if d.dev == nil {
		dev, err := NewDevice(d.cfg, d.parentDialer)
		if err != nil {
			d.lifecycleMu.Unlock()
			return nil, err
		}
		d.dev = dev
	}
	dev := d.dev
	d.lifecycleMu.Unlock()

	// Do not hold lifecycleMu across Start so Disconnect() is never blocked by a
	// slow chained parentDialer.ListenPacket.
	if err := dev.Start(ctx); err != nil {
		return nil, err
	}
	return dev, nil
}

func (d *Dialer) Alive() bool {
	if d.parentDialer == nil {
		return true
	}
	return d.parentDialer.Alive()
}

func (d *Dialer) Connect() error {
	d.lifecycleMu.Lock()
	d.closed = false
	dev := d.dev
	d.lifecycleMu.Unlock()
	if dev != nil {
		// Reset stale UDP socket bound to a previous parent dialer on failover.
		dev.udpMu.Lock()
		old := dev.udpConn
		dev.udpConn = nil
		dev.udpConnFast.Store(nil)
		dev.udpMu.Unlock()
		if old != nil {
			_ = old.Close()
		}
	}
	if d.parentDialer != nil {
		return d.parentDialer.Connect()
	}
	return nil
}

func (d *Dialer) Disconnect() error {
	d.lifecycleMu.Lock()
	d.closed = true
	dev := d.dev
	d.dev = nil
	d.lifecycleMu.Unlock()
	var err error
	if dev != nil {
		err = dev.Close()
	}
	if d.parentDialer != nil {
		if perr := d.parentDialer.Disconnect(); err == nil {
			err = perr
		}
	}
	return err
}

func resolveAddrForTunnel(ctx context.Context, dev *Device, network, address string) ([]netip.AddrPort, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portNum == 0 {
		return nil, fmt.Errorf("wireguard: invalid port %q", portStr)
	}
	port := uint16(portNum)
	wantV4 := dev.stack.LocalIPv4().IsValid()
	wantV6 := dev.stack.LocalIPv6().IsValid()
	switch {
	case strings.HasSuffix(network, "4"):
		wantV6 = false
	case strings.HasSuffix(network, "6"):
		wantV4 = false
	}
	if ip, perr := netip.ParseAddr(host); perr == nil {
		ip = ip.Unmap()
		if (ip.Is4() && !wantV4) || (ip.Is6() && !wantV6) {
			return nil, netstack.ErrUnsupportedFamily
		}
		return []netip.AddrPort{netip.AddrPortFrom(ip, port)}, nil
	}
	var ips []netip.Addr
	if dev.dns != nil {
		ips, err = dev.dns.resolve(ctx, dev.stack, host, wantV4, wantV6)
	} else {
		ips, err = resolveHostIPs(ctx, dev.parentDialer, host, wantV4, wantV6)
	}
	if err != nil {
		return nil, err
	}
	out := make([]netip.AddrPort, 0, len(ips))
	for _, ip := range ips {
		out = append(out, netip.AddrPortFrom(ip, port))
	}
	return out, nil
}

func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dev, err := d.ensureStarted(ctx)
	if err != nil {
		return nil, err
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
		targets, err := resolveAddrForTunnel(ctx, dev, network, address)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, dst := range targets {
			conn, err := dev.stack.DialTCP(ctx, dst)
			if err == nil {
				return conn, nil
			}
			lastErr = err
			if ctx.Err() != nil {
				break
			}
		}
		if lastErr == nil {
			lastErr = errors.New("wireguard: no target address")
		}
		return nil, lastErr
	case "udp", "udp4", "udp6":
		targets, err := resolveAddrForTunnel(ctx, dev, network, address)
		if err != nil {
			return nil, err
		}
		pc, err := dev.stack.ListenUDP()
		if err != nil {
			return nil, err
		}
		return &netproxy.BindPacketConn{
			PacketConn: &wgPacketConn{UDPConn: pc, dev: dev},
			Address:    net.UDPAddrFromAddrPort(targets[0]),
		}, nil
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func (d *Dialer) ListenPacket(ctx context.Context, _ string) (net.PacketConn, error) {
	dev, err := d.ensureStarted(ctx)
	if err != nil {
		return nil, err
	}
	pc, err := dev.stack.ListenUDP()
	if err != nil {
		return nil, err
	}
	return &wgPacketConn{UDPConn: pc, dev: dev}, nil
}

type wgPacketConn struct {
	*netstack.UDPConn
	dev *Device
}

func (c *wgPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	switch a := addr.(type) {
	case *net.UDPAddr:
		return c.WriteToAddrPort(p, a.AddrPort())
	case *netproxy.ProxyAddr:
		ctx, cancel := netproxy.NewDialTimeoutContext()
		defer cancel()
		targets, err := resolveAddrForTunnel(ctx, c.dev, "udp", a.String())
		if err != nil {
			return 0, err
		}
		return c.WriteToAddrPort(p, targets[0])
	default:
		return c.UDPConn.WriteTo(p, addr)
	}
}
