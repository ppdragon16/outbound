// from https://github.com/Dreamacro/clash/blob/master/component/simple-obfs/tls.go

package simpleobfs

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/pool"
)

const (
	// 5 (TLS record header) + chunkSize == 16384 (exact 16 KiB pool class, avoiding 20K/32K rounding).
	chunkSize = (1 << 14) - 5
)

// TLSObfs is shadowsocks tls simple-obfs implementation
type TLSObfs struct {
	net.Conn
	server        string
	remain        int
	hdrOff        int
	firstRequest  bool
	firstResponse bool
	writeBroken   bool
	writeErr      error
	rMu           sync.Mutex
	wMu           sync.Mutex
	hdrBuf        [107]byte // 105-byte first-response prefix + 2-byte length (embedded to avoid heap escape)
	writeHdr      [5]byte
	writeVec      [2][]byte
	writeBufs     net.Buffers
}

// CloseWrite forwards the half-close to the inner conn so a relay FIN
// propagates through the obfs layer as a transport FIN.
func (to *TLSObfs) CloseWrite() error {
	return netproxy.ForwardCloseWrite(to.Conn)
}

func (to *TLSObfs) Upstream() any { return to.Conn }

func (to *TLSObfs) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	to.rMu.Lock()
	defer to.rMu.Unlock()
	if to.remain > 0 {
		length := to.remain
		if length > len(b) {
			length = len(b)
		}

		n, err := io.ReadFull(to.Conn, b[:length])
		to.remain -= n
		if to.remain > 0 && errors.Is(err, io.EOF) {
			return n, io.ErrUnexpectedEOF
		}
		return n, err
	}

	for {
		// Combine prefix + 2-byte length into a single ReadFull (5B steady-state,
		// 107B first response). Preserve hdrOff and firstResponse across short
		// reads / read timeouts so a retry resumes cleanly without losing framing.
		hdrLen := 5
		if to.firstResponse {
			// type + ver + lensize + 91 = 96
			// type + ver + lensize + 1 = 6
			// type + ver = 3; plus 2-byte length = 107
			hdrLen = 107
		}
		if to.hdrOff < hdrLen {
			n, err := io.ReadFull(to.Conn, to.hdrBuf[to.hdrOff:hdrLen])
			to.hdrOff += n
			if err != nil {
				if to.hdrOff > 0 && errors.Is(err, io.EOF) {
					return 0, io.ErrUnexpectedEOF
				}
				return 0, err
			}
		}
		length := int(binary.BigEndian.Uint16(to.hdrBuf[hdrLen-2 : hdrLen]))
		to.hdrOff = 0
		to.firstResponse = false
		if length == 0 {
			// A zero-length record makes no progress; skip it and read the
			// next 5-byte record header instead.
			continue
		}
		if length > len(b) {
			n, err := to.Conn.Read(b)
			to.remain = length - n
			if to.remain > 0 && errors.Is(err, io.EOF) {
				return n, io.ErrUnexpectedEOF
			}
			return n, err
		}
		n, err := io.ReadFull(to.Conn, b[:length])
		if n < length {
			to.remain = length - n
		}
		if to.remain > 0 && errors.Is(err, io.EOF) {
			return n, io.ErrUnexpectedEOF
		}
		return n, err
	}
}
func (to *TLSObfs) Write(b []byte) (int, error) {
	to.wMu.Lock()
	defer to.wMu.Unlock()
	length := len(b)
	for i := 0; i < length; i += chunkSize {
		end := i + chunkSize
		if end > length {
			end = length
		}

		n, err := to.write(b[i:end])
		if err != nil {
			return i + n, err
		}
	}
	return length, nil
}

func (to *TLSObfs) write(b []byte) (int, error) {
	if to.writeBroken {
		return 0, to.writeErr
	}
	if to.firstRequest {
		helloMsg := makeClientHelloMsg(b, to.server)
		written, err := iout.WriteFull(to.Conn, helloMsg)
		pool.PutBuffer(helloMsg)
		if err != nil {
			if written > 0 {
				to.writeBroken = true
				to.writeErr = err
			}
			return 0, err
		}
		to.firstRequest = false
		return len(b), nil
	}
	to.writeHdr[0], to.writeHdr[1], to.writeHdr[2] = 0x17, 0x03, 0x03
	binary.BigEndian.PutUint16(to.writeHdr[3:5], uint16(len(b)))
	to.writeVec[0] = to.writeHdr[:]
	to.writeVec[1] = b
	to.writeBufs = to.writeVec[:]
	written, err := to.writeBufs.WriteTo(to.Conn)
	if err != nil {
		if written > 0 {
			to.writeBroken = true
			to.writeErr = err
		}
		return 0, err
	}
	return len(b), nil
}

// NewTLSObfs return a SimpleObfs
func NewTLSObfs(conn net.Conn, server string) net.Conn {
	return &TLSObfs{
		Conn:          conn,
		server:        server,
		firstRequest:  true,
		firstResponse: true,
	}
}

func makeClientHelloMsg(data []byte, server string) []byte {
	var random [28]byte
	var sessionID [32]byte
	fastrand.Read(random[:])
	fastrand.Read(sessionID[:])

	length := uint16(212 + len(data) + len(server))
	buf := pool.GetBuffer(5 + int(length))[:0]

	// handshake, TLS 1.0 version, length
	buf = append(buf, 22)
	buf = append(buf, 0x03, 0x01)
	buf = binary.BigEndian.AppendUint16(buf, length)

	// clientHello, length, TLS 1.2 version
	buf = append(buf, 1)
	buf = append(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, uint16(208+len(data)+len(server)))
	buf = append(buf, 0x03, 0x03)

	// random with timestamp, sid len, sid
	buf = binary.BigEndian.AppendUint32(buf, uint32(time.Now().Unix()))
	buf = append(buf, random[:]...)
	buf = append(buf, 32)
	buf = append(buf, sessionID[:]...)

	// cipher suites
	buf = append(buf, 0x00, 0x38)
	buf = append(buf,
		0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0, 0x2f,
		0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67, 0xc0, 0x0a,
		0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d,
		0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
	)

	// compression
	buf = append(buf, 0x01, 0x00)

	// extension length
	buf = binary.BigEndian.AppendUint16(buf, uint16(79+len(data)+len(server)))

	// session ticket
	buf = append(buf, 0x00, 0x23)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(data)))
	buf = append(buf, data...)

	// server name
	buf = append(buf, 0x00, 0x00)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(server)+5))
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(server)+3))
	buf = append(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(server)))
	buf = append(buf, server...)

	// ec_point
	buf = append(buf, 0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02)

	// groups
	buf = append(buf, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18)

	// signature
	buf = append(buf,
		0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05,
		0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01,
		0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
	)

	// encrypt then mac
	buf = append(buf, 0x00, 0x16, 0x00, 0x00)

	// extended master secret
	buf = append(buf, 0x00, 0x17, 0x00, 0x00)

	return buf
}
