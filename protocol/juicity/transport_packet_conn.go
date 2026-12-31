package juicity

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/quic-go"
)

type TransportPacketConn struct {
	*quic.Transport
	// sharedTransport indicates that Transport is owned by the Dialer and shared
	// across active QUIC connections; Close must not tear down Transport/Conn
	// and deadline changes must not mutate the shared UDP socket.
	sharedTransport bool
	proxyAddr       *net.UDPAddr
	tgt             netip.AddrPort
	masterKey       []byte
	firstIv         []byte
	mu              sync.Mutex
	readMu          sync.Mutex

	// readDeadline is the deadline installed by SetDeadline/SetReadDeadline.
	// It is deliberately NOT armed on the shared UDP socket: that socket is
	// read by the QUIC transport's demultiplexer, where an expired deadline is
	// a "temporary" error the reader retries, i.e. a spin. ReadNonQUICPacket
	// only returns on its context, a queued packet, or transport close, so the
	// deadline is carried by a context instead.
	readDeadlineMu sync.Mutex
	readDeadline   time.Time
	readEpoch      uint64
	readCtx        context.Context
	readCtxEpoch   uint64
	readCancel     context.CancelFunc
	writeDeadline  time.Time
	closed         bool
	closeCtx       context.Context
	closeCancel    context.CancelFunc
}

// LocalAddr implements net.PacketConn.
func (c *TransportPacketConn) LocalAddr() net.Addr {
	return c.Conn.LocalAddr()
}

// SetDeadline implements net.PacketConn. Reads are bounded by the context built
// from the stored deadline; the write deadline is only forwarded to the socket
// when this connection exclusively owns the transport.
func (c *TransportPacketConn) SetDeadline(t time.Time) error {
	c.readDeadlineMu.Lock()
	c.readDeadline = t
	c.readEpoch++
	if c.readCancel != nil {
		c.readCancel()
		c.readCancel = nil
	}
	c.writeDeadline = t
	c.readDeadlineMu.Unlock()
	if c.sharedTransport {
		return nil
	}
	return c.Conn.SetWriteDeadline(t)
}

// SetReadDeadline implements net.PacketConn.
func (c *TransportPacketConn) SetReadDeadline(t time.Time) error {
	c.readDeadlineMu.Lock()
	c.readDeadline = t
	c.readEpoch++
	if c.readCancel != nil {
		c.readCancel()
		c.readCancel = nil
	}
	c.readDeadlineMu.Unlock()
	return nil
}

// readContext returns a cached context that expires with the stored read
// deadline or when Close/SetReadDeadline is called, so steady-state reads with
// an active deadline do not allocate a context+timer per packet.
func (c *TransportPacketConn) readContext() (context.Context, uint64, error) {
	c.readDeadlineMu.Lock()
	defer c.readDeadlineMu.Unlock()
	if c.closed {
		return nil, 0, net.ErrClosed
	}
	if !c.readDeadline.IsZero() && !c.readDeadline.After(time.Now()) {
		return nil, 0, os.ErrDeadlineExceeded
	}
	if c.closeCtx == nil {
		c.closeCtx, c.closeCancel = context.WithCancel(context.Background())
	}
	if c.readCtx != nil && c.readCtxEpoch == c.readEpoch && c.readCtx.Err() == nil {
		return c.readCtx, c.readEpoch, nil
	}
	if c.readCancel != nil {
		c.readCancel()
		c.readCancel = nil
	}
	var ctx context.Context
	var cancel context.CancelFunc
	if c.readDeadline.IsZero() {
		ctx, cancel = context.WithCancel(c.closeCtx)
	} else {
		ctx, cancel = context.WithDeadline(c.closeCtx, c.readDeadline)
	}
	c.readCtx = ctx
	c.readCtxEpoch = c.readEpoch
	c.readCancel = cancel
	return ctx, c.readEpoch, nil
}

// SetWriteDeadline implements net.PacketConn.
func (c *TransportPacketConn) SetWriteDeadline(t time.Time) error {
	c.readDeadlineMu.Lock()
	c.writeDeadline = t
	c.readDeadlineMu.Unlock()
	if c.sharedTransport {
		return nil
	}
	return c.Conn.SetWriteDeadline(t)
}

func (c *TransportPacketConn) Write(b []byte) (int, error) {
	return c.WriteToAddrPort(b, c.tgt)
}

func (c *TransportPacketConn) Read(b []byte) (n int, err error) {
	n, _, err = c.ReadFromAddrPort(b)
	return n, err
}

// ReadFrom implements net.PacketConn.
func (c *TransportPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, ap, err := c.ReadFromAddrPort(p)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

// WriteTo implements net.PacketConn.
func (c *TransportPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	ap, err := protocol.ToAddrPort(addr)
	if err != nil {
		return 0, err
	}
	return c.WriteToAddrPort(p, ap)
}

// ReadFromAddrPort reads a packet and returns the source address as netip.AddrPort.
func (c *TransportPacketConn) ReadFromAddrPort(p []byte) (n int, ap netip.AddrPort, err error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	wireSize := min(len(p)+CipherConf.SaltLen+CipherConf.TagLen+1, 65535)
	buf := pool.GetBuffer(wireSize)
	defer pool.PutBuffer(buf)
	for {
		ctx, epoch, rerr := c.readContext()
		if rerr != nil {
			return 0, netip.AddrPort{}, rerr
		}
		n, _, err = c.Transport.ReadNonQUICPacket(ctx, buf)
		c.readDeadlineMu.Lock()
		closed := c.closed
		epochChanged := c.readEpoch != epoch
		expired := !c.readDeadline.IsZero() && !c.readDeadline.After(time.Now())
		if !epochChanged && err != nil && c.readCancel != nil {
			c.readCancel()
			c.readCancel = nil
			c.readCtx = nil
		}
		c.readDeadlineMu.Unlock()
		if err != nil {
			if closed {
				return 0, netip.AddrPort{}, net.ErrClosed
			}
			if epochChanged {
				if expired {
					return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
				}
				continue
			}
			if errors.Is(err, context.DeadlineExceeded) {
				return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
			}
			return 0, netip.AddrPort{}, err
		}
		break
	}
	plain, err := decryptJuicityUDP(c.masterKey, buf[:n], CipherConf)
	if err != nil {
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(err)
	}
	if len(plain) > len(p) {
		return 0, c.tgt, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	n = copy(p, plain)
	return n, c.tgt, nil
}

// WriteToAddrPort writes a packet to the target address.
// Returns plaintext length as required by the io.Writer/PacketConn contract.
func (c *TransportPacketConn) WriteToAddrPort(b []byte, ap netip.AddrPort) (n int, err error) {
	c.readDeadlineMu.Lock()
	closed := c.closed
	writeDeadline := c.writeDeadline
	c.readDeadlineMu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	if c.sharedTransport && !writeDeadline.IsZero() && !time.Now().Before(writeDeadline) {
		return 0, os.ErrDeadlineExceeded
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var saltBuf [32]byte
	var salt []byte
	if c.firstIv != nil {
		salt = c.firstIv
		c.firstIv = nil
	} else {
		// init() asserts CipherConf.SaltLen == 32; slicing directly avoids
		// pooling fallback tainting saltBuf's escape analysis.
		salt = saltBuf[:CipherConf.SaltLen]
		salt[0] = 0
		salt[1] = 0
		fastrand.Read(salt[2:])
	}
	toWrite, err := encryptJuicityUDP(c.masterKey, b, salt, CipherConf)
	if err != nil {
		return 0, err
	}
	defer pool.PutBuffer(toWrite)
	wn, err := c.Transport.WriteTo(toWrite, c.proxyAddr)
	if err != nil {
		return 0, err
	}
	if wn != len(toWrite) {
		return 0, io.ErrShortWrite
	}
	return len(b), nil
}

// Close releases this packet conn. When the underlying Transport is shared
// with the Dialer, Close only cancels in-flight reads on this conn so other
// QUIC connections on the Dialer remain intact.
func (c *TransportPacketConn) Close() error {
	c.readDeadlineMu.Lock()
	alreadyClosed := c.closed
	c.closed = true
	readCancel := c.readCancel
	c.readCancel = nil
	c.readCtx = nil
	cancel := c.closeCancel
	c.readDeadlineMu.Unlock()
	if readCancel != nil {
		readCancel()
	}
	if cancel != nil {
		cancel()
	}
	if c.sharedTransport || alreadyClosed {
		return nil
	}
	var err error
	if c.Transport != nil {
		err = c.Transport.Close()
	}
	if c.Conn != nil {
		if closeErr := c.Conn.Close(); err == nil {
			err = closeErr
		}
	}
	return err
}
