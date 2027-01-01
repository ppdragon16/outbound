package snell

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

func init() {
	protocol.Register("snell", NewDialer)
}

// Config configures a Snell v4/v6 protocol dialer.
type Config struct {
	Version int
	PSK     []byte
	UserKey []byte
	Mode    V6Mode
	Reuse   bool
	MaxIdle int
}

// Dialer implements netproxy.Dialer for Snell v4 (compatible with v5 TCP) and v6.
type Dialer struct {
	protocol.StatelessDialer
	proxyAddress string
	version      int
	psk          []byte
	userKey      []byte
	mode         V6Mode
	reuse        bool
	profile      *v6Profile
	pool         *sessionPool
}

// NewDialer constructs a Snell protocol dialer from header.Feature1 (*Config).
func NewDialer(parentDialer netproxy.Dialer, header protocol.Header) (netproxy.Dialer, error) {
	if parentDialer == nil {
		return nil, errors.New("snell: nil parent dialer")
	}
	cfg, ok := header.Feature1.(*Config)
	if !ok || cfg == nil {
		return nil, fmt.Errorf("snell: invalid feature config %T", header.Feature1)
	}
	ver := cfg.Version
	if ver == 0 || ver == Version5 {
		ver = Version4
	}
	if ver != Version4 && ver != Version6 {
		return nil, fmt.Errorf("snell: unsupported version %d (want 4, 5, or 6)", cfg.Version)
	}
	if len(cfg.PSK) == 0 {
		return nil, errors.New("snell: missing PSK")
	}
	if len(cfg.UserKey) > MaxClientIDLen {
		return nil, fmt.Errorf("snell: userkey exceeds %d bytes", MaxClientIDLen)
	}
	if cfg.MaxIdle < 0 || cfg.MaxIdle > MaxReusePoolIdle {
		return nil, fmt.Errorf("snell: invalid max_idle %d (want 0..%d)", cfg.MaxIdle, MaxReusePoolIdle)
	}
	var profile *v6Profile
	if ver == Version6 {
		if err := ValidateV6PSK(cfg.PSK); err != nil {
			return nil, err
		}
		if cfg.Mode != V6ModeDefault && cfg.Mode != V6ModeUnshaped && cfg.Mode != V6ModeUnsafeRaw {
			return nil, fmt.Errorf("snell: invalid v6 mode %d", cfg.Mode)
		}
		if cfg.Mode == V6ModeDefault {
			profile = newV6Profile(cfg.PSK)
		}
	} else if cfg.Mode != V6ModeDefault {
		return nil, errors.New("snell: mode is only supported on version 6")
	}

	psk := append([]byte(nil), cfg.PSK...)
	var userKey []byte
	if len(cfg.UserKey) > 0 {
		userKey = append([]byte(nil), cfg.UserKey...)
	}
	d := &Dialer{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: parentDialer,
		},
		proxyAddress: header.ProxyAddress,
		version:      ver,
		psk:          psk,
		userKey:      userKey,
		mode:         cfg.Mode,
		reuse:        cfg.Reuse,
		profile:      profile,
	}
	if cfg.Reuse {
		d.pool = newSessionPool(cfg.MaxIdle)
	}
	return d, nil
}

func (d *Dialer) Connect() error {
	if d.ParentDialer != nil {
		if err := d.ParentDialer.Connect(); err != nil {
			return err
		}
	}
	if d.pool != nil {
		d.pool.reopen()
	}
	return nil
}

func (d *Dialer) Disconnect() error {
	if d.pool != nil {
		d.pool.close()
	}
	if d.ParentDialer != nil {
		return d.ParentDialer.Disconnect()
	}
	return nil
}

func parseTarget(addr string) (host string, port uint16, err error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, err
	}
	if len(host) == 0 || len(host) > 255 {
		return "", 0, fmt.Errorf("snell: invalid target host %q", host)
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p == 0 {
		return "", 0, fmt.Errorf("snell: invalid target port %q", portStr)
	}
	return host, uint16(p), nil
}

func withContextDeadline(ctx context.Context, conn net.Conn, fn func() error) error {
	dl, hasDeadline := ctx.Deadline()
	if hasDeadline {
		_ = conn.SetDeadline(dl)
	}
	var stop func() bool
	if ctx.Done() != nil {
		stop = context.AfterFunc(ctx, func() {
			_ = conn.SetDeadline(time.Now())
		})
	}
	err := fn()
	stopped := true
	if stop != nil {
		stopped = stop()
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	// netpoller can wake conn.SetDeadline(dl) slightly before context.WithTimeout
	// updates ctx.Err(); normalize that race to context.DeadlineExceeded.
	if hasDeadline && isTimeoutErr(err) && !time.Now().Before(dl) {
		return context.DeadlineExceeded
	}
	if err == nil && (hasDeadline || !stopped) {
		_ = conn.SetDeadline(time.Time{})
	}
	return err
}

func (d *Dialer) dialRawSession(ctx context.Context) (*snellSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	start := time.Now()
	conn, err := d.ParentDialer.DialContext(ctx, "tcp", d.proxyAddress)
	if err != nil {
		return nil, err
	}
	protocol.ReportHandshake(d.proxyAddress, time.Since(start))
	return newSnellSession(conn, d.version, d.psk, d.mode, d.profile), nil
}

// startWarmIdle asynchronously dials one spare session into the pool using the
// already-reserved single-flight warm slot.
func (d *Dialer) startWarmIdle(parentCtx context.Context, gen uint64) {
	go func() {
		if parentCtx.Err() != nil {
			d.pool.finishWarm(nil, gen)
			return
		}
		ctx, cancel := context.WithTimeout(parentCtx, reuseWarmDialTimeout)
		s, err := d.dialRawSession(ctx)
		cancel()
		if err != nil {
			s = nil
		}
		d.pool.finishWarm(s, gen)
	}()
}

func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp":
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		host, port, err := parseTarget(addr)
		if err != nil {
			return nil, err
		}
		if d.reuse {
			var gen uint64
			for {
				s, sGen, open := d.pool.take()
				if !open {
					return nil, net.ErrClosed
				}
				gen = sGen
				if s == nil {
					break
				}
				if !isIdleConnAlive(s.conn) {
					_ = s.close()
					continue
				}
				if d.pool.isClosed() {
					_ = s.close()
					return nil, net.ErrClosed
				}
				return &reuseConn{
					s:       s,
					pool:    d.pool,
					poolGen: sGen,
					userKey: d.userKey,
					host:    host,
					port:    port,
				}, nil
			}
			s, err := d.dialRawSession(ctx)
			if err != nil {
				return nil, err
			}
			warmCtx, open := d.pool.tryStartWarm(gen)
			if !open {
				_ = s.close()
				return nil, net.ErrClosed
			}
			if warmCtx != nil {
				d.startWarmIdle(warmCtx, gen)
			}
			return &reuseConn{
				s:       s,
				pool:    d.pool,
				poolGen: gen,
				userKey: d.userKey,
				host:    host,
				port:    port,
			}, nil
		}
		s, err := d.dialRawSession(ctx)
		if err != nil {
			return nil, err
		}
		return &streamConn{
			s:       s,
			userKey: d.userKey,
			host:    host,
			port:    port,
		}, nil

	case "udp":
		pc, err := d.ListenPacket(ctx, addr)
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

func (d *Dialer) ListenPacket(ctx context.Context, _ string) (net.PacketConn, error) {
	s, err := d.dialRawSession(ctx)
	if err != nil {
		return nil, err
	}
	err = withContextDeadline(ctx, s.conn, func() error {
		if err := s.writeUDPRequest(d.userKey); err != nil {
			return err
		}
		// Wait for ReplyTunnel before returning so datagrams are never coalesced
		// with CommandUDP (rejected by snell-server v6).
		return s.readReply()
	})
	if err != nil {
		_ = s.close()
		return nil, err
	}
	return newPacketConn(s), nil
}
