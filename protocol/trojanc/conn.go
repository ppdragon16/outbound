package trojanc

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/socks5"
)

var (
	CRLF = []byte{13, 10}
)

const (
	CommandConnect = 0x01
	CommandUDP     = 0x03
)

type Conn struct {
	net.Conn
	addr    socks5.AddressInfo
	command byte
	pass    [56]byte // Hex SHA224

	writeMutex sync.Mutex
	onceWrite  bool
	// writeBroken marks a connection whose framing is no longer trustworthy:
	// a short write may have left a partial frame on the wire, and the peer
	// would mis-parse anything appended after it.
	writeBroken bool
}

func NetworkToByte(network string) byte {
	switch network {
	case "tcp":
		return CommandConnect
	case "udp":
		return CommandUDP
	default:
		return 0
	}
}

func (c *Conn) Upstream() any { return c.Conn }

type trojanCloseWriteConn struct {
	Conn
	netproxy.CloseWriter
}

func newConn(conn net.Conn, addr socks5.AddressInfo, network string, hexPass []byte) net.Conn {
	if cw, ok := conn.(netproxy.CloseWriter); ok {
		w := &trojanCloseWriteConn{
			Conn: Conn{
				Conn:    conn,
				addr:    addr,
				command: NetworkToByte(network),
			},
			CloseWriter: cw,
		}
		copy(w.pass[:], hexPass)
		return w
	}
	c := &Conn{
		Conn:    conn,
		addr:    addr,
		command: NetworkToByte(network),
	}
	copy(c.pass[:], hexPass)
	return c
}

// NewConn now accepts the pre-computed hexPass to save CPU cycles.
func NewConn(conn net.Conn, addr *socks5.AddressInfo, network string, hexPass []byte) net.Conn {
	var info socks5.AddressInfo
	if addr != nil {
		info = *addr
	}
	return newConn(conn, info, network, hexPass)
}

// WriteTo forwards downstream io.WriterTo / splice(2) or pooled 32 KiB copying
// without falling back to stdlib's unpooled 32 KiB io.Copy buffer.
func (c *Conn) WriteTo(w io.Writer) (int64, error) {
	return netproxy.CopyPooledOrSplice(w, c.Conn)
}

// ReadFrom sends the one-time Trojan header with the first chunk and then
// delegates directly to c.Conn for CommandConnect so uploads can use splice(2).
func (c *Conn) ReadFrom(r io.Reader) (int64, error) {
	if c.command != CommandConnect {
		buf := pool.GetBuffer(32 << 10)
		defer pool.PutBuffer(buf)
		return io.CopyBuffer(struct{ io.Writer }{c}, r, buf)
	}
	c.writeMutex.Lock()
	once := c.onceWrite
	broken := c.writeBroken
	c.writeMutex.Unlock()
	if broken {
		return 0, net.ErrClosed
	}
	if once {
		return netproxy.CopyPooledOrSplice(c.Conn, r)
	}
	var total int64
	buf := pool.GetBuffer(32 << 10)
	defer func() {
		if buf != nil {
			pool.PutBuffer(buf)
		}
	}()
	for {
		nr, rerr := r.Read(buf)
		if nr > 0 {
			nw, werr := c.Write(buf[:nr])
			total += int64(nw)
			if werr != nil {
				return total, werr
			}
			if nw != nr {
				return total, io.ErrShortWrite
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
		c.writeMutex.Lock()
		once = c.onceWrite
		broken = c.writeBroken
		c.writeMutex.Unlock()
		if broken {
			return total, net.ErrClosed
		}
		if once {
			break
		}
	}
	pool.PutBuffer(buf)
	buf = nil
	n, err := netproxy.CopyPooledOrSplice(c.Conn, r)
	return total + n, err
}

func (c *Conn) Write(b []byte) (n int, err error) {
	c.writeMutex.Lock()
	defer c.writeMutex.Unlock()

	if c.writeBroken {
		return 0, net.ErrClosed
	}

	if !c.onceWrite {
		// Coalesce Trojan header + first payload into a single pooled write (up
		// to 64 KiB) so the first flight stays a single TLS record and single
		// syscall instead of emitting an isolated ~70B header record.
		const maxHeaderLen = 56 + 2 + 1 + 259 + 2
		const maxCoalesceLen = 64 << 10
		bufSize := min(maxHeaderLen+len(b), maxCoalesceLen)
		buf := pool.GetBuffer(bufSize)
		defer pool.PutBuffer(buf)

		// 1. Write Password Hash and CRLF
		curr := copy(buf, c.pass[:])
		curr += copy(buf[curr:], CRLF)

		// 2. Write Trojan Request (Command + Address)
		buf[curr] = c.command
		curr++

		aLen, err := socks5.WriteAddrInfoInplace(&c.addr, buf[curr:])
		if err != nil {
			return 0, fmt.Errorf("failed to write address: %w", err)
		}
		curr += aLen

		// 3. Write second CRLF
		curr += copy(buf[curr:], CRLF)

		// 4. Append payload into the same pooled buffer up to bufSize, then write tail if any.
		inlined := copy(buf[curr:], b)
		nw, err := iout.WriteFull(c.Conn, buf[:curr+inlined])
		if err != nil {
			if nw > 0 {
				c.writeBroken = true
			}
			payloadWritten := 0
			if nw > curr {
				payloadWritten = nw - curr
			}
			return payloadWritten, fmt.Errorf("failed to write handshake: %w", err)
		}
		c.onceWrite = true
		if inlined < len(b) {
			n2, err := iout.WriteFull(c.Conn, b[inlined:])
			if err != nil {
				if c.command == CommandUDP {
					c.writeBroken = true
				}
				return inlined + n2, fmt.Errorf("failed to write handshake: %w", err)
			}
		}

		return len(b), nil
	}

	nw, err := iout.WriteFull(c.Conn, b)
	if err != nil {
		if c.command == CommandUDP && nw > 0 {
			c.writeBroken = true
		}
		return nw, err
	}
	return nw, nil
}
