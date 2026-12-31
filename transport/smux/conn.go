package smux

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/socks5"
)

const maxResponseErrorLen = 4096

func readUvarint(r io.Reader) (uint64, error) {
	var b [1]byte
	var x uint64
	var s uint
	for i := range binary.MaxVarintLen64 {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, err
		}
		if b[0] < 0x80 {
			if i == binary.MaxVarintLen64-1 && b[0] > 1 {
				return 0, errors.New("smux: varint overflows uint64")
			}
			return x | uint64(b[0])<<s, nil
		}
		x |= uint64(b[0]&0x7f) << s
		s += 7
	}
	return 0, errors.New("smux: varint overflows uint64")
}

func sanitizeErrorMessage(message []byte) []byte {
	// Sanitize: remote server may include protocol-internal bytes
	// (e.g. flags, invalid UTF-8) in the error message. Strip them
	// to avoid garbled log output and downstream parsing issues.
	message = bytes.ToValidUTF8(message, nil)
	return bytes.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return -1
		}
		return r
	}, message)
}

type Conn struct {
	net.Conn

	addr       string
	udp        bool
	packetAddr bool

	onceRead    bool
	onceWrite   bool
	writeBroken bool
	writeMu     sync.Mutex
}

func readUvarintError(r io.Reader) ([]byte, error) {
	msgLen, err := readUvarint(r)
	if err != nil {
		return nil, err
	}
	if msgLen > maxResponseErrorLen {
		return nil, fmt.Errorf("error message too large (%d bytes)", msgLen)
	}
	if msgLen == 0 {
		return nil, nil
	}
	message := make([]byte, msgLen)
	if _, err := io.ReadFull(r, message); err != nil {
		return nil, err
	}
	return sanitizeErrorMessage(message), nil
}

func ReadResponse(conn net.Conn) error {
	var status [1]byte
	if _, err := io.ReadFull(conn, status[:]); err != nil {
		return err
	}
	if status[0] == statusError {
		message, err := readUvarintError(conn)
		if err != nil {
			return fmt.Errorf("smux failed to read: %w", err)
		}
		return errors.New("smux failed to read: " + string(message))
	}
	return nil
}

func (c *Conn) Read(b []byte) (n int, err error) {
	if !c.onceRead {
		err = ReadResponse(c.Conn)
		if err != nil {
			return
		}
		c.onceRead = true
	}
	return c.Conn.Read(b)
}

// WriteTo forwards to the underlying smux stream's WriteTo (zero-copy splice
// out of the stream's bufferRing) after consuming the one-time response byte.
func (c *Conn) WriteTo(w io.Writer) (int64, error) {
	if !c.onceRead {
		if err := ReadResponse(c.Conn); err != nil {
			return 0, err
		}
		c.onceRead = true
	}
	if wt, ok := c.Conn.(io.WriterTo); ok {
		return wt.WriteTo(w)
	}
	return io.Copy(w, c.Conn)
}

type StreamRequest struct {
	Destination string
	UDP         bool
	PacketAddr  bool
}

func WriteStreamRequest(buf *pool.PooledBuffer, streamRequest *StreamRequest) error {
	var flags uint16
	if streamRequest.UDP {
		flags |= flagUDP
	}
	if streamRequest.PacketAddr {
		flags |= flagAddr
	}
	var fb [2]byte
	binary.BigEndian.PutUint16(fb[:], flags)
	_, _ = buf.Write(fb[:])
	return socks5.WriteAddr(streamRequest.Destination, buf)
}

func (c *Conn) Write(b []byte) (n int, err error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeBroken {
		return 0, net.ErrClosed
	}
	if !c.onceWrite {
		var flags uint16
		if c.udp {
			flags |= flagUDP
		}
		if c.packetAddr {
			flags |= flagAddr
		}
		dest := c.addr
		if c.packetAddr && dest == "" {
			dest = muxDestination
		}
		addrInfo, aerr := socks5.AddressFromString(dest)
		if aerr != nil {
			return 0, aerr
		}
		var hdrBuf [2 + 1 + 1 + 255 + 2]byte
		binary.BigEndian.PutUint16(hdrBuf[:2], flags)
		addrLen, werr := socks5.WriteAddrInfoInplace(addrInfo, hdrBuf[2:])
		if werr != nil {
			return 0, werr
		}
		hdrLen := 2 + addrLen
		buf := pool.GetBuffer(hdrLen + len(b))
		defer pool.PutBuffer(buf)
		copy(buf, hdrBuf[:hdrLen])
		copy(buf[hdrLen:], b)
		type enqueuedTracker interface {
			BytesEnqueued() uint32
		}
		tracker, hasTracker := c.Conn.(enqueuedTracker)
		var enqueuedBefore uint32
		if hasTracker {
			enqueuedBefore = tracker.BytesEnqueued()
		}
		written, werr := c.Conn.Write(buf)
		if werr != nil {
			// Also poison when a smux Stream enqueued the StreamRequest frame
			// into sendLoop before timing out in Phase 2 (written == 0, yet
			// sendLoop will still transmit the header on the wire).
			if written > 0 || (hasTracker && tracker.BytesEnqueued() != enqueuedBefore) {
				c.writeBroken = true
			}
			if written > hdrLen {
				return written - hdrLen, werr
			}
			return 0, werr
		}
		c.onceWrite = true
		return len(b), nil
	}
	return c.Conn.Write(b)
}

// CloseWrite forwards half-close to the underlying smux stream so callers can
// signal a clean FIN without tearing down the read direction.
func (c *Conn) CloseWrite() error {
	return netproxy.ForwardCloseWrite(c.Conn)
}

func (c *Conn) Upstream() any { return c.Conn }
