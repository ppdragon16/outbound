// protocol spec:
// https://trojan-gfw.github.io/trojan/protocol

package vless

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/vmess"
	"google.golang.org/protobuf/proto"
)

var (
	FailAuthErr = fmt.Errorf("incorrect UUID")
)

type Metadata struct {
	vmess.Metadata
	Flow string
	Mux  bool
}

// isFramedUDP reports whether Conn itself applies VLESS's 2-byte length-prefixed
// UDP framing (true for plain UDP and PacketAddr; false for TCP, Vision, and XUDP/Mux).
func (c *Conn) Upstream() any { return c.Conn }

func (m Metadata) isFramedUDP() bool {
	return m.Network == "udp" && m.Flow != XRV && !m.Mux
}

type Conn struct {
	net.Conn
	metadata            Metadata
	cmdKey              []byte
	cmdKeyBuf           [16]byte
	cachedProxyAddrIpIP netip.AddrPort

	writeMutex      sync.Mutex
	readMutex       sync.Mutex
	onceWrite       bool
	writeBroken     bool
	writeErr        error
	readInitialized bool
	readInitErr     error
	timerMu         sync.Mutex
	flushTimer      *time.Timer
	hasFlushTimer   atomic.Bool
	closed          atomic.Bool

	addonsBytes []byte
	readLenBuf  [2]byte
	respHdrBuf  [2]byte
	pktAddrBuf  [19]byte
	udpReader   *iout.AdaptiveReader
	readClosed  atomic.Bool
}

// Unwrap returns the underlying net.Conn, allowing transport layers
// (e.g. mux keepalive) to traverse down to the raw TCP connection.
func (c *Conn) Unwrap() net.Conn {
	return c.Conn
}

func (c *Conn) stopFlushTimer() {
	if c.hasFlushTimer.Load() {
		c.timerMu.Lock()
		if c.flushTimer != nil {
			c.flushTimer.Stop()
			c.flushTimer = nil
			c.hasFlushTimer.Store(false)
		}
		c.timerMu.Unlock()
	}
}

// CloseWrite forwards the half-close to the inner conn so a relay FIN
// propagates through the tunnel as a transport FIN.
func (c *Conn) CloseWrite() error {
	c.stopFlushTimer()
	if cw, ok := c.Conn.(netproxy.CloseWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

// Close stops any pending initial-flush timer and closes the underlying conn
// without waiting on writeMutex (which Write holds across blocking I/O).
func (c *Conn) Close() error {
	c.closed.Store(true)
	c.readClosed.Store(true)
	c.stopFlushTimer()
	err := c.Conn.Close()
	if c.readMutex.TryLock() {
		if c.udpReader != nil {
			c.udpReader.Release()
			c.udpReader = nil
		}
		c.readMutex.Unlock()
	}
	return err
}

func (c *Conn) getUDPReaderLocked() *iout.AdaptiveReader {
	if c.udpReader == nil {
		c.udpReader = iout.NewAdaptiveReader(c.Conn)
	}
	return c.udpReader
}

func NewConn(conn net.Conn, metadata Metadata, cmdKey []byte) (c *Conn, err error) {
	return NewConnContext(context.Background(), conn, metadata, cmdKey)
}

func NewConnContext(ctx context.Context, conn net.Conn, metadata Metadata, cmdKey []byte) (c *Conn, err error) {
	return newConnContextWithAddons(ctx, conn, metadata, cmdKey, nil)
}

func newConnContextWithAddons(ctx context.Context, conn net.Conn, metadata Metadata, cmdKey []byte, premarshaledAddons []byte) (c *Conn, err error) {

	// DO NOT use pool here because Close() cannot interrupt the reading or writing, which will modify the value of the pool buffer.
	c = &Conn{
		Conn:     conn,
		metadata: metadata,
	}
	if len(cmdKey) <= len(c.cmdKeyBuf) {
		c.cmdKey = c.cmdKeyBuf[:len(cmdKey)]
	} else {
		c.cmdKey = make([]byte, len(cmdKey))
	}
	copy(c.cmdKey, cmdKey)
	if metadata.isFramedUDP() && !metadata.IsPacketAddr() {
		if c.metadata.CachedAddr.IsValid() {
			c.cachedProxyAddrIpIP = netip.AddrPortFrom(c.metadata.CachedAddr, c.metadata.Port)
		} else {
			proxyAddrIp, err := common.ResolveUDPAddrContext(ctx, net.JoinHostPort(c.metadata.Hostname, strconv.Itoa(int(c.metadata.Port))))
			if err != nil {
				return nil, err
			}
			c.cachedProxyAddrIpIP = proxyAddrIp.AddrPort()
		}
	}
	if metadata.Flow != "" {
		if len(premarshaledAddons) > 0 {
			c.addonsBytes = premarshaledAddons
		} else {
			c.addonsBytes, err = proto.Marshal(&Addons{
				Flow: metadata.Flow,
			})
			if err != nil {
				return nil, err
			}
		}
	}
	if metadata.Network == "tcp" && metadata.IsClient {
		c.timerMu.Lock()
		c.flushTimer = time.AfterFunc(100*time.Millisecond, func() {
			// avoid the situation where the server sends messages first
			_, _ = c.Write(nil)
		})
		c.hasFlushTimer.Store(true)
		c.timerMu.Unlock()
	}
	return c, nil
}

func (c *Conn) IntrinsicConn() net.Conn {
	return c.Conn
}

// reqHeader builds the request header into a small pooled buffer. The payload
// is written separately via net.Buffers so a large payload cannot inflate this
// buffer past the pool's largest bucket (the same cliff anytls hit).
func (c *Conn) reqHeader() (buf []byte) {
	addrLen := c.metadata.AddrLen()
	if !c.metadata.Mux {
		buf = pool.GetBuffer(1 + 16 + len(c.addonsBytes) + 1 + 1 + 2 + 1 + addrLen)
	} else {
		buf = pool.GetBuffer(1 + 16 + len(c.addonsBytes) + 1 + 1)
	}
	start := 0
	buf[start] = 0 // version
	start += 1
	copy(buf[start:], c.cmdKey)
	start += 16
	buf[start] = byte(len(c.addonsBytes)) // length of addons
	start += 1
	copy(buf[start:], c.addonsBytes)
	start += len(c.addonsBytes)
	if !c.metadata.Mux {
		buf[start] = vmess.NetworkToByte(c.metadata.Network) // inst
		start += 1
		binary.BigEndian.PutUint16(buf[start:], c.metadata.Port) // port
		start += 2
		buf[start] = vmess.MetadataTypeToByte(c.metadata.Type) // addr type
		start += 1
		c.metadata.PutAddr(buf[start:])
	} else {
		buf[start] = vmess.NetworkToByte("mux") // inst
	}
	return buf
}

func (c *Conn) Write(b []byte) (n int, err error) {
	// logrus.Println("VLESS CONN WRITE", hex.EncodeToString(b))
	c.writeMutex.Lock()
	defer c.writeMutex.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	c.stopFlushTimer()
	if c.metadata.isFramedUDP() {
		if c.metadata.IsPacketAddr() {
			return 0, errors.New("vless: PacketAddr requires WriteTo/WriteToAddrPort")
		}
		return c.writeUDPLocked(b)
	}
	return c.write(b)
}

func (c *Conn) writeUDPLocked(p []byte) (n int, err error) {
	if len(p) > math.MaxUint16 {
		return 0, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	// Coalesce the 2-byte length prefix and the payload into one pooled
	// buffer and one Write: the previous two-write shape produced two
	// downstream TLS records / smux frames and two syscalls per datagram.
	buf := pool.GetBuffer(2 + len(p))
	defer pool.PutBuffer(buf)
	binary.BigEndian.PutUint16(buf, uint16(len(p)))
	copy(buf[2:], p)
	if n, err = c.write(buf); err != nil {
		return 0, err
	}
	return n - 2, nil
}

func (c *Conn) write(b []byte) (n int, err error) {
	if c.writeBroken {
		return 0, c.writeErr
	}
	if !c.onceWrite {
		if c.metadata.IsClient {
			header := c.reqHeader()
			defer pool.PutBuffer(header)
			if len(b) == 0 {
				var written int
				if written, err = iout.WriteFull(c.Conn, header); err != nil {
					werr := fmt.Errorf("write header: %w", err)
					if written > 0 {
						c.writeBroken = true
						c.writeErr = werr
					}
					return 0, werr
				}
			} else if len(header)+len(b) <= cap(header) {
				full := header[:len(header)+len(b)]
				copy(full[len(header):], b)
				var written int
				if written, err = iout.WriteFull(c.Conn, full); err != nil {
					werr := fmt.Errorf("write header: %w", err)
					if written > 0 {
						c.writeBroken = true
						c.writeErr = werr
					}
					return 0, werr
				}
			} else {
				const maxCoalesceLen = 64 << 10
				buf := pool.GetBuffer(min(len(header)+len(b), maxCoalesceLen))
				copy(buf, header)
				inlined := copy(buf[len(header):], b)
				written, err := iout.WriteFull(c.Conn, buf[:len(header)+inlined])
				pool.PutBuffer(buf)
				if err != nil {
					werr := fmt.Errorf("write header: %w", err)
					if written > 0 {
						c.writeBroken = true
						c.writeErr = werr
					}
					return 0, werr
				}
				// Header and inlined prefix are already on the wire; mark
				// onceWrite before writing the tail so a tail error never
				// causes a subsequent Write to emit a duplicate VLESS header.
				c.onceWrite = true
				if inlined < len(b) {
					n2, err := iout.WriteFull(c.Conn, b[inlined:])
					if err != nil {
						werr := fmt.Errorf("write payload tail: %w", err)
						if c.metadata.isFramedUDP() {
							// UDP frames carry a 2-byte length prefix whose
							// caller discards inlined+n2 and returns (0, err),
							// leaving a truncated frame on the wire.
							c.writeBroken = true
							c.writeErr = werr
						}
						return inlined + n2, werr
					}
				}
			}
			c.onceWrite = true
			return len(b), nil
		}
	}
	if c.metadata.isFramedUDP() {
		n, err = iout.WriteFull(c.Conn, b)
		if err != nil && n > 0 {
			c.writeBroken = true
			c.writeErr = err
		}
		return n, err
	}
	return c.Conn.Write(b)
}

func (c *Conn) unlockUDPRead() {
	if c.readClosed.Load() && c.udpReader != nil {
		c.udpReader.Release()
		c.udpReader = nil
	}
	c.readMutex.Unlock()
	if c.readClosed.Load() {
		c.readMutex.Lock()
		if c.udpReader != nil {
			c.udpReader.Release()
			c.udpReader = nil
		}
		c.readMutex.Unlock()
	}
}

func (c *Conn) Read(b []byte) (n int, err error) {
	c.readMutex.Lock()
	if c.metadata.isFramedUDP() {
		defer c.unlockUDPRead()
		if c.metadata.IsPacketAddr() {
			return 0, errors.New("vless: PacketAddr requires ReadFrom/ReadFromAddrPort")
		}
		return c.readUDPLocked(b)
	}
	defer c.readMutex.Unlock()
	return c.read(b)
}

func (c *Conn) readUDPLocked(p []byte) (n int, err error) {
	r := c.getUDPReaderLocked()
	if err = c.ensureReadHeaderFromLocked(r); err != nil {
		return 0, err
	}
	if _, err = io.ReadFull(r, c.readLenBuf[:]); err != nil {
		return 0, err
	}
	length := int(binary.BigEndian.Uint16(c.readLenBuf[:]))
	if len(p) < length {
		// Drain the oversized datagram so its tail cannot be mistaken for
		// the next packet.
		if _, discardErr := io.CopyN(io.Discard, r, int64(length)); discardErr != nil {
			return 0, discardErr
		}
		return 0, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	return io.ReadFull(r, p[:length])
}

func (c *Conn) ensureReadHeaderLocked() error {
	return c.ensureReadHeaderFromLocked(c.Conn)
}

func (c *Conn) ensureReadHeaderFromLocked(r io.Reader) error {
	if c.readInitialized {
		return nil
	}
	if c.readInitErr != nil {
		return c.readInitErr
	}
	var err error
	var consumed int
	if c.metadata.IsClient {
		consumed, err = c.readRespHeaderCountFrom(r)
	} else {
		consumed, err = c.readReqHeaderCount()
	}
	if err != nil {
		var ne net.Error
		if consumed == 0 && errors.As(err, &ne) && ne.Timeout() {
			return err
		}
		c.readInitErr = err
		return err
	}
	c.readInitialized = true
	return nil
}

func (c *Conn) read(b []byte) (n int, err error) {
	if err = c.ensureReadHeaderLocked(); err != nil {
		return 0, err
	}
	return c.Conn.Read(b)
}

// tcpConn wraps *Conn for TCP stream connections so it implements io.WriterTo
// without conflicting with *Conn's net.PacketConn WriteTo([]byte, net.Addr).
type tcpConn struct {
	*Conn
}

// WriteTo implements io.WriterTo: consumes the one-time VLESS header and then
// delegates directly via io.Copy(w, c.Conn), restoring splice(2) and downstream
// io.WriterTo / io.ReaderFrom fast paths.
func (c *tcpConn) WriteTo(w io.Writer) (int64, error) {
	c.readMutex.Lock()
	defer c.readMutex.Unlock()
	if err := c.ensureReadHeaderLocked(); err != nil {
		return 0, err
	}
	return netproxy.CopyPooledOrSplice(w, c.Conn.Conn)
}

// ReadFrom implements io.ReaderFrom: sends the one-time VLESS request header
// with the first chunk and then delegates directly to c.Conn.Conn so Linux
// splice(2) is preserved on uploads.
func (c *tcpConn) ReadFrom(r io.Reader) (int64, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if !c.metadata.IsClient {
		return netproxy.CopyPooledOrSplice(c.Conn.Conn, r)
	}
	c.writeMutex.Lock()
	once := c.onceWrite
	broken := c.writeBroken
	werr := c.writeErr
	c.writeMutex.Unlock()
	if broken {
		return 0, werr
	}
	if once {
		return netproxy.CopyPooledOrSplice(c.Conn.Conn, r)
	}
	var total int64
	buf := pool.GetBuffer(32 << 10)
	defer pool.PutBuffer(buf)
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
		werr = c.writeErr
		c.writeMutex.Unlock()
		if broken {
			return total, werr
		}
		if once {
			break
		}
	}
	n, err := netproxy.CopyPooledOrSplice(c.Conn.Conn, r)
	return total + n, err
}

var (
	_ net.Conn             = (*tcpConn)(nil)
	_ io.WriterTo          = (*tcpConn)(nil)
	_ io.ReaderFrom        = (*tcpConn)(nil)
	_ netproxy.CloseWriter = (*tcpConn)(nil)
)

func (c *Conn) readReqHeaderCount() (consumed int, err error) {
	buf := pool.GetBuffer(18)
	defer pool.PutBuffer(buf)
	if consumed, err = io.ReadFull(c.Conn, buf); err != nil {
		return consumed, err
	}
	if buf[0] != 0 {
		return consumed, fmt.Errorf("version %v is not supprted", buf[0])
	}
	if subtle.ConstantTimeCompare(c.cmdKey[:16], buf[1:17]) != 1 {
		return consumed, FailAuthErr
	}
	if _, err = io.CopyN(io.Discard, c.Conn, int64(buf[17])); err != nil { // ignore addons
		return consumed, err
	}
	buf2 := pool.GetBuffer(4)
	defer pool.PutBuffer(buf2)
	if _, err = io.ReadFull(c.Conn, buf2); err != nil {
		return consumed, err
	}
	if err = CompleteMetadataFromReader(&c.metadata, buf2, c.Conn); err != nil {
		return consumed, err
	}
	return consumed, nil
}

func (c *Conn) readRespHeaderCountFrom(r io.Reader) (consumed int, err error) {
	buf := c.respHdrBuf[:]
	if consumed, err = io.ReadFull(r, buf); err != nil {
		return consumed, err
	}
	if buf[0] != 0 {
		return consumed, fmt.Errorf("version %v is not supprted", buf[0])
	}
	if buf[1] > 0 {
		if _, err = io.CopyN(io.Discard, r, int64(buf[1])); err != nil {
			return consumed, err
		}
	}
	return consumed, nil
}
