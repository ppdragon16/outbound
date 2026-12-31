package vision

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
)

type PacketConn struct {
	*Conn
	xudp xudpBase
}

type XUDPPacketConn struct {
	net.Conn
	xudp          xudpBase
	muWrite       sync.Mutex
	writeBroken   bool
	writeErr      error
	needHandshake bool
}

type xudpBase struct {
	readMu      sync.Mutex
	readScratch [32]byte // embedded to avoid per-packet stack-array escape through io.ReadFull (6B header + up to 26B inline addr)
	udpReader   *iout.AdaptiveReader
	readClosed  atomic.Bool
	closeOnce   sync.Once
	closeErr    error
	network     string
	addr        string
	addrPort    netip.AddrPort
	lastAddr    netip.AddrPort // guarded by readMu; reused for Keep frames with frameLength == 4
}

func (x *xudpBase) init(network, addr string) {
	x.network = network
	x.addr = addr
	if network == "udp" && addr != "" {
		if ap, perr := netip.ParseAddrPort(addr); perr == nil {
			x.addrPort = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		}
	}
}

// NewXUDPPacketConn wraps a raw VLESS Mux connection for standalone XUDP without
// Vision TLS filtering or padding.
func NewXUDPPacketConn(conn net.Conn, network, addr string) *XUDPPacketConn {
	pc := &XUDPPacketConn{
		Conn:          conn,
		needHandshake: true,
	}
	pc.xudp.init(network, addr)
	return pc
}

func (x *xudpBase) getUDPReaderLocked(conn net.Conn) *iout.AdaptiveReader {
	if x.udpReader == nil {
		x.udpReader = iout.NewAdaptiveReader(conn)
	}
	return x.udpReader
}

func (x *xudpBase) close(conn net.Conn) error {
	x.closeOnce.Do(func() {
		x.readClosed.Store(true)
		x.closeErr = conn.Close()
		if x.readMu.TryLock() {
			if x.udpReader != nil {
				x.udpReader.Release()
				x.udpReader = nil
			}
			x.readMu.Unlock()
		}
	})
	return x.closeErr
}

func (c *PacketConn) Close() error {
	return c.xudp.close(c.Conn)
}

func (c *XUDPPacketConn) Close() error {
	return c.xudp.close(c.Conn)
}

type stringAddr string

func (s stringAddr) Network() string { return "udp" }
func (s stringAddr) String() string  { return string(s) }

func (c *PacketConn) Read(b []byte) (n int, err error) {
	switch c.xudp.network {
	case "tcp":
		return c.Conn.Read(b)
	case "udp":
		n, _, err = c.ReadFromAddrPort(b)
		return n, err
	default:
		return 0, fmt.Errorf("unsupported network: %s", c.xudp.network)
	}
}

func (c *PacketConn) Write(b []byte) (n int, err error) {
	switch c.xudp.network {
	case "tcp":
		return c.Conn.Write(b)
	case "udp":
		if c.xudp.addrPort.IsValid() {
			return c.WriteToAddrPort(b, c.xudp.addrPort)
		}
		return c.WriteTo(b, stringAddr(c.xudp.addr))
	default:
		return 0, fmt.Errorf("unsupported network: %s", c.xudp.network)
	}
}

func (c *PacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, ap, err := c.ReadFromAddrPort(p)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

func (c *PacketConn) ReadFromAddrPort(p []byte) (n int, addr netip.AddrPort, err error) {
	return c.xudp.readFromAddrPort(c.Conn, p)
}

func (c *XUDPPacketConn) Read(b []byte) (n int, err error) {
	n, _, err = c.ReadFromAddrPort(b)
	return n, err
}

func (c *XUDPPacketConn) Write(b []byte) (n int, err error) {
	if c.xudp.addrPort.IsValid() {
		return c.WriteToAddrPort(b, c.xudp.addrPort)
	}
	return c.WriteTo(b, stringAddr(c.xudp.addr))
}

func (c *XUDPPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, ap, err := c.ReadFromAddrPort(p)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

func (c *XUDPPacketConn) ReadFromAddrPort(p []byte) (n int, addr netip.AddrPort, err error) {
	return c.xudp.readFromAddrPort(c.Conn, p)
}

func (c *XUDPPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	ap, aErr := protocol.ToAddrPort(addr)
	if aErr != nil {
		return 0, aErr
	}
	return c.WriteToAddrPort(p, ap)
}

func (c *XUDPPacketConn) WriteToAddrPort(p []byte, ap netip.AddrPort) (n int, err error) {
	return writeXUDPPacket(c.Conn, &c.muWrite, &c.writeBroken, &c.writeErr, &c.needHandshake, p, ap)
}

// +-------------------+-------------------+
// | Frame Length (2B) | Frame Header (4B) |
// +-------------------+-------------------+
// |Net Type (1B) | PORT (2B)  | IP Type (1B) | IP Address |
// +-------------------+-------------------+
// |   Length Data     |     Payload      |
// +-------------------+-------------------+
func (x *xudpBase) readFromAddrPort(conn net.Conn, p []byte) (n int, addr netip.AddrPort, err error) {
	x.readMu.Lock()
	defer func() {
		if x.readClosed.Load() && x.udpReader != nil {
			x.udpReader.Release()
			x.udpReader = nil
		}
		x.readMu.Unlock()
		if x.readClosed.Load() {
			x.readMu.Lock()
			if x.udpReader != nil {
				x.udpReader.Release()
				x.udpReader = nil
			}
			x.readMu.Unlock()
		}
	}()
	r := x.getUDPReaderLocked(conn)
	// Loop rather than recurse: a stream of KeepAlive or option-less frames
	// would otherwise grow the stack unboundedly.
	frameLengthBytes := x.readScratch[:2]
	frameHeaderBytes := x.readScratch[2:6]
	for {
		addr = netip.AddrPort{}

		// Read frame length (2 bytes)
		if _, err = io.ReadFull(r, frameLengthBytes); err != nil {
			return 0, netip.AddrPort{}, err
		}
		frameLength := binary.BigEndian.Uint16(frameLengthBytes)
		if frameLength < 4 {
			return 0, netip.AddrPort{}, fmt.Errorf("invalid vision packet frame length: %d", frameLength)
		}

		// Read frame header (4 bytes)
		if _, err = io.ReadFull(r, frameHeaderBytes); err != nil {
			return 0, netip.AddrPort{}, err
		}

		switch frameHeaderBytes[2] {
		case 0x01:
			return 0, netip.AddrPort{}, fmt.Errorf("unexpected frame new")
		case 0x02:
			// Keep
			if frameLength > 4 {
				addrLen := int(frameLength - 4)
				var addrData []byte
				var pooled bool
				if addrLen <= len(x.readScratch)-6 {
					addrData = x.readScratch[6 : 6+addrLen]
				} else {
					addrData = pool.GetBuffer(addrLen)
					pooled = true
				}
				if _, err = io.ReadFull(r, addrData); err != nil {
					if pooled {
						pool.PutBuffer(addrData)
					}
					return 0, netip.AddrPort{}, err
				}
				addr, err = ReadPacketAddr(addrData)
				if pooled {
					pool.PutBuffer(addrData)
				}
				if err != nil {
					return 0, netip.AddrPort{}, err
				}
				if addr.Addr().Is4In6() {
					addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
				}
				x.lastAddr = addr
			} else {
				addr = x.lastAddr
				if !addr.IsValid() {
					addr = x.addrPort
				}
			}
		case 0x03:
			return 0, netip.AddrPort{}, io.EOF
		case 0x04:
			// KeepAlive: drain any trailing metadata bytes and optional
			// OptionData padding so framing stays aligned and padding is never
			// returned as a UDP datagram.
			if frameLength > 4 {
				if _, err = io.CopyN(io.Discard, r, int64(frameLength-4)); err != nil {
					return 0, netip.AddrPort{}, err
				}
			}
			if frameHeaderBytes[3]&1 == 1 {
				if _, err = io.ReadFull(r, frameLengthBytes); err != nil {
					return 0, netip.AddrPort{}, err
				}
				padLen := binary.BigEndian.Uint16(frameLengthBytes)
				if padLen > 0 {
					if _, err = io.CopyN(io.Discard, r, int64(padLen)); err != nil {
						return 0, netip.AddrPort{}, err
					}
				}
			}
			continue
		default:
			return 0, netip.AddrPort{}, fmt.Errorf("unsupported frame header: %x", frameHeaderBytes[2])
		}

		if frameHeaderBytes[3]&1 == 1 {
			break
		}
	}

	// Read length and payload
	if _, err = io.ReadFull(r, frameLengthBytes); err != nil {
		return 0, netip.AddrPort{}, err
	}
	length := binary.BigEndian.Uint16(frameLengthBytes)

	// Compare in int: casting len(p) to uint16 wraps any buffer of 65536
	// bytes (dae's full-range DNS forward buffer, and the pool's largest
	// bucket) to 0, which would classify every datagram as oversized and
	// drop the whole UDP path of the connection.
	if int(length) > len(p) {
		// Drain the frame so the stream stays aligned for the next
		// datagram, then report the drop as a short buffer instead of
		// leaving the connection unreadable.
		if _, discardErr := io.CopyN(io.Discard, r, int64(length)); discardErr != nil {
			return 0, netip.AddrPort{}, discardErr
		}
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(io.ErrShortBuffer)
	}

	n, err = io.ReadFull(r, p[:length])
	return n, addr, err
}

// +------------------------+------------------------+
// |  Metadata Length (2B)  |    Session ID (2B)    |
// +------------------------+------------------------+
// |    Type (1B)          |    Options (1B)        |
// |    (New=1/Keep=2)     |                        |
// +------------------------+------------------------+
// |  Protocol Type (1B)    |                       |
// +------------------------+                       |
// |     Target Address     |       Port            |
// |     (Variable)         |                       |
// +------------------------+------------------------+
// |     Global ID (8B)     |                       |
// |     (Optional)         |                       |
// +------------------------+------------------------+
// |   Data Length (2B)     |      Payload          |
// +------------------------+------------------------+
func (pc *PacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	ap, aErr := protocol.ToAddrPort(addr)
	if aErr != nil {
		return 0, aErr
	}
	return pc.WriteToAddrPort(p, ap)
}

func (pc *PacketConn) WriteToAddrPort(p []byte, ap netip.AddrPort) (n int, err error) {
	return writeXUDPPacket(&pc.writer, &pc.muWrite, &pc.writeBroken, &pc.writeErr, &pc.needHandshake, p, ap)
}

func writeXUDPPacket(w io.Writer, muWrite *sync.Mutex, writeBroken *bool, writeErr *error, needHandshake *bool, p []byte, ap netip.AddrPort) (n int, err error) {
	dataLen := len(p)
	if dataLen > math.MaxUint16 {
		return 0, netproxy.DatagramDropped(io.ErrShortBuffer)
	}
	packetAddrLen := IPAddrToPacketAddrLength(ap)
	if packetAddrLen == 0 {
		return 0, errors.New("invalid IP")
	}
	prefixLen := 7 + packetAddrLen
	buf := pool.GetBuffer(prefixLen + 2 + dataLen)
	defer pool.PutBuffer(buf)
	if err := PutPacketAddr(buf[7:prefixLen], ap); err != nil {
		return 0, err
	}
	metaLen := prefixLen - 2
	buf[0] = byte(metaLen >> 8)
	buf[1] = byte(metaLen)
	buf[2] = 0
	buf[3] = 0
	buf[5] = 1 // option
	buf[6] = 2 // udp
	buf[prefixLen] = byte(dataLen >> 8)
	buf[prefixLen+1] = byte(dataLen)
	copy(buf[prefixLen+2:], p)

	muWrite.Lock()
	defer muWrite.Unlock()
	if *writeBroken {
		return 0, *writeErr
	}
	if *needHandshake {
		buf[4] = 1 // new
	} else {
		buf[4] = 2 // keep
	}
	written, err := iout.WriteFull(w, buf)
	if err != nil {
		if written > 0 {
			*writeBroken = true
			*writeErr = err
		}
		return 0, err
	}
	if *needHandshake {
		*needHandshake = false
	}
	return dataLen, nil
}

func IPAddrToPacketAddrLength(addr netip.AddrPort) int {
	nip := addr.Addr().Unmap()
	if !nip.IsValid() {
		return 0
	}

	if nip.Is4() {
		return 1 + 4 + 2
	} else {
		return 1 + 16 + 2
	}
}

func PutPacketAddr(src []byte, addr netip.AddrPort) error {
	nip := addr.Addr().Unmap()
	if !nip.IsValid() {
		return errors.New("invalid IP")
	}

	if nip.Is4() {
		ip4 := nip.As4()
		binary.BigEndian.PutUint16(src[0:2], addr.Port())
		src[2] = 1
		copy(src[3:7], ip4[:])
	} else {
		ip16 := nip.As16()
		binary.BigEndian.PutUint16(src[0:2], addr.Port())
		src[2] = 3
		copy(src[3:19], ip16[:])
	}

	return nil
}

func ReadPacketAddr(p []byte) (addr netip.AddrPort, err error) {
	if len(p) < 4 {
		return netip.AddrPort{}, fmt.Errorf("packet address too short: %d", len(p))
	}
	p = p[1:]
	port := binary.BigEndian.Uint16(p[0:2])
	ipType := p[2]
	ip := p[3:]
	switch ipType {
	case 1:
		if len(ip) < 4 {
			return netip.AddrPort{}, fmt.Errorf("truncated IPv4 packet address: %d bytes", len(ip))
		}
		ip = ip[:4]
	case 3:
		if len(ip) < 16 {
			return netip.AddrPort{}, fmt.Errorf("truncated IPv6 packet address: %d bytes", len(ip))
		}
		ip = ip[:16]
	default:
		return netip.AddrPort{}, fmt.Errorf("unsupported packet address type: %d", ipType)
	}
	ipAddr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.AddrPort{}, errors.New("invalid IP")
	}
	return netip.AddrPortFrom(ipAddr, port), nil
}
