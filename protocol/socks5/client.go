// Modified from https://github.com/nadoo/glider/tree/v0.16.2

package socks5

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"

	"github.com/daeuniverse/outbound/protocol/infra/socks"
)

// NewSocks5Dialer returns a socks5 proxy netproxy.
func NewSocks5Dialer(s string, d netproxy.Dialer) (netproxy.Dialer, error) {
	return NewSocks5(s, d)
}

func (s *Socks5) dialAndConnect(ctx context.Context, cmd byte, target string) (net.Conn, string, error) {
	c, err := s.ParentDialer.DialContext(ctx, "tcp", s.addr)
	if err != nil {
		return nil, "", fmt.Errorf("[socks5]: dial to %s error: %w", s.addr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = c.SetDeadline(time.Now())
	})
	buf := pool.GetBuffer(socks.MaxAddrLen)
	defer pool.PutBuffer(buf)
	bAddr, err := s.connect(c, target, cmd, buf)
	canceled := !stopCancel()
	if err != nil {
		_ = c.Close()
		if canceled && ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		return nil, "", err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		_ = c.Close()
		return nil, "", ctxErr
	}
	var bindAddr string
	if cmd == socks.CmdUDPAssociate {
		// Format before deferred PutBuffer(buf) releases bAddr's backing slice.
		bindAddr = bAddr.String()
	}
	_ = c.SetDeadline(time.Time{})
	return c, bindAddr, nil
}

func (s *Socks5) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "tcp":
		c, _, err := s.dialAndConnect(ctx, socks.CmdConnect, address)
		return c, err
	case "udp":
		c, err := s.ListenPacket(ctx, address)
		if err != nil {
			return nil, err
		}
		return &netproxy.BindPacketConn{
			PacketConn: c,
			Address:    netproxy.NewAddr("udp", address),
		}, nil
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func (s *Socks5) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	// RFC 1928 section 7: the DST.ADDR/DST.PORT of a UDP ASSOCIATE request
	// carries the address the client expects to send UDP datagrams *from*,
	// and the server MAY use it to restrict the association. It is not the
	// proxy target — filling the target in made source-checking servers drop
	// every proxied datagram while DNS kept working through its TCP fallback
	// (daeuniverse/dae#1144). dae cannot know its post-NAT source address, so
	// the RFC's all-zeros form ("address unspecified") is the only correct
	// value.
	ctrlConn, uAddress, err := s.dialAndConnect(ctx, socks.CmdUDPAssociate, "0.0.0.0:0")
	if err != nil {
		return nil, err
	}

	h, p, err := net.SplitHostPort(uAddress)
	if err != nil {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("[socks5] invalid bind address: %w", err)
	}
	// if returned bind ip is unspecified (empty, 0.0.0.0, or ::)
	if ip := net.ParseIP(h); h == "" || (ip != nil && ip.IsUnspecified()) {
		// indicate using conventional addr
		h, _, _ = net.SplitHostPort(s.addr)
		uAddress = net.JoinHostPort(h, p)
	}

	conn, err := s.ParentDialer.DialContext(ctx, "udp", uAddress)
	if err != nil {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("[socks5] dialudp to %s error: %w", uAddress, err)
	}

	return NewPktConn(conn, ctrlConn), nil
}

// connect takes an existing connection to a socks5 proxy server,
// and commands the server to extend that connection to target,
// which must be a canonical address with a host and port.
func (s *Socks5) connect(conn net.Conn, target string, cmd byte, buf []byte) (addr socks.Addr, err error) {
	// Credentials must come in pairs or not at all, and fit the protocol's
	// 1..255 byte limits, checked before the greeting: a password alone (or
	// an over-length field) would otherwise silently select anonymous
	// authentication and fail against auth-requiring servers with a
	// confusing "requires authentication" error. Port of the same-shape fix
	// in the dae-next tree.
	hasAuth := len(s.user) > 0
	if len(s.user) > 255 || len(s.password) > 255 || hasAuth != (len(s.password) > 0) {
		return nil, fmt.Errorf("socks5 username/password must contain 1 to 255 bytes")
	}
	buf = append(buf[:0], Version)
	if hasAuth {
		buf = append(buf, 2 /* num auth methods */, socks.AuthNone, socks.AuthPassword)
	} else {
		buf = append(buf, 1 /* num auth methods */, socks.AuthNone)
	}

	if _, err := conn.Write(buf); err != nil {
		return addr, errors.New("proxy: failed to write greeting to SOCKS5 proxy at " + s.addr + ": " + err.Error())
	}

	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return addr, errors.New("proxy: failed to read greeting from SOCKS5 proxy at " + s.addr + ": " + err.Error())
	}
	if buf[0] != Version {
		return addr, errors.New("proxy: SOCKS5 proxy at " + s.addr + " has unexpected version " + strconv.Itoa(int(buf[0])))
	}
	switch buf[1] {
	case socks.AuthNone:
	case socks.AuthPassword:
		if !hasAuth {
			return addr, errors.New("proxy: SOCKS5 proxy at " + s.addr + " selected unrequested username/password authentication")
		}
		buf = buf[:0]
		buf = append(buf, 1 /* password protocol version */)
		buf = append(buf, uint8(len(s.user)))
		buf = append(buf, s.user...)
		buf = append(buf, uint8(len(s.password)))
		buf = append(buf, s.password...)

		if _, err := conn.Write(buf); err != nil {
			return addr, errors.New("proxy: failed to write authentication request to SOCKS5 proxy at " + s.addr + ": " + err.Error())
		}

		if _, err := io.ReadFull(conn, buf[:2]); err != nil {
			return addr, errors.New("proxy: failed to read authentication reply from SOCKS5 proxy at " + s.addr + ": " + err.Error())
		}
		if buf[0] != 1 {
			return addr, errors.New("proxy: SOCKS5 proxy at " + s.addr + " has unexpected auth version " + strconv.Itoa(int(buf[0])))
		}
		if buf[1] != 0 {
			return addr, errors.New("proxy: SOCKS5 proxy at " + s.addr + " rejected username/password")
		}
	case 0xff:
		return addr, errors.New("proxy: SOCKS5 proxy at " + s.addr + " requires authentication")
	default:
		return addr, errors.New("proxy: SOCKS5 proxy at " + s.addr + " selected unsupported auth method " + strconv.Itoa(int(buf[1])))
	}

	buf = buf[:0]
	buf = append(buf, Version, cmd, 0 /* reserved */)
	buf, err = socks.AppendParseAddr(target, buf)
	if err != nil {
		return nil, err
	}

	if _, err := conn.Write(buf); err != nil {
		return addr, errors.New("proxy: failed to write connect request to SOCKS5 proxy at " + s.addr + ": " + err.Error())
	}

	// read VER REP RSV
	if _, err := io.ReadFull(conn, buf[:3]); err != nil {
		return addr, errors.New("proxy: failed to read connect reply from SOCKS5 proxy at " + s.addr + ": " + err.Error())
	}
	if buf[0] != Version {
		return addr, errors.New("proxy: SOCKS5 proxy at " + s.addr + " has unexpected reply version " + strconv.Itoa(int(buf[0])))
	}

	failure := "unknown error"
	if int(buf[1]) < len(socks.Errors) {
		failure = socks.Errors[buf[1]].Error()
		if strings.Contains(failure, "command not supported") {
			failure += " by socks5 server: " + socks.Command[cmd]
		}
	}

	if len(failure) > 0 {
		return addr, errors.New("proxy: SOCKS5 proxy at " + s.addr + " failed to connect: " + failure)
	}

	return socks.ReadAddr(conn, buf[:cap(buf)])
}
