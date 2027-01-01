// from https://github.com/Dreamacro/clash/blob/master/component/simple-obfs/http.go

package simpleobfs

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/pool"
)

// HTTPObfs is shadowsocks http simple-obfs implementation
type HTTPObfs struct {
	net.Conn
	host          string
	port          string
	path          string
	buf           []byte
	offset        int
	headerBuf     []byte // accumulates the first response until "\r\n\r\n" arrives
	firstRequest  bool
	firstResponse bool
	writeBroken   bool
	writeErr      error
	wMu           sync.Mutex
	rMu           sync.Mutex
}

func (ho *HTTPObfs) Upstream() any { return ho.Conn }

// maxResponseHeaderSize bounds how many terminator-less bytes the first
// response may accumulate before the peer is declared misbehaving.
const maxResponseHeaderSize = 8192

var httpHeaderEnd = []byte("\r\n\r\n")

// CloseWrite forwards the half-close to the inner conn so a relay FIN
// propagates through the obfs layer as a transport FIN.
func (ho *HTTPObfs) CloseWrite() error {
	return netproxy.ForwardCloseWrite(ho.Conn)
}

// readFirstResponseLocked accumulates bytes from ho.Conn until the HTTP header
// terminator "\r\n\r\n" arrives, returning the accumulated slice, the offset
// of the body prefix, any trailing read error observed on the final Read, and
// any fatal header error. Caller must hold ho.rMu.
func (ho *HTTPObfs) readFirstResponseLocked() (orig []byte, bodyStart int, readErr error, headerErr error) {
	buf := pool.GetBuffer(1 << 15)
	defer pool.PutBuffer(buf)
	for {
		// The "\r\n\r\n"-terminated header may straddle TCP segments, and a
		// single read can carry the complete header plus kilobytes of body.
		// Search the fast single-read slice first to avoid copying into
		// headerBuf on the common case.
		n, err := ho.Conn.Read(buf)
		if n > 0 {
			if len(ho.headerBuf) == 0 {
				if idx := bytes.Index(buf[:n], httpHeaderEnd); idx != -1 {
					ho.firstResponse = false
					if idx+4 < n {
						rem := append([]byte(nil), buf[idx+4:n]...)
						return rem, 0, err, nil
					}
					return nil, 0, err, nil
				}
			}
			ho.headerBuf = append(ho.headerBuf, buf[:n]...)
			if idx := bytes.Index(ho.headerBuf, httpHeaderEnd); idx != -1 {
				orig = ho.headerBuf
				ho.headerBuf = nil
				ho.firstResponse = false
				return orig, idx + 4, err, nil
			}
			if len(ho.headerBuf) > maxResponseHeaderSize {
				ho.headerBuf = nil
				return nil, 0, nil, fmt.Errorf("simple-obfs http: response header exceeds %d bytes", maxResponseHeaderSize)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				truncated := len(ho.headerBuf) > 0
				ho.headerBuf = nil
				if truncated {
					return nil, 0, nil, io.ErrUnexpectedEOF
				}
				return nil, 0, nil, io.EOF
			}
			var ne net.Error
			if !(errors.As(err, &ne) && ne.Timeout()) {
				ho.headerBuf = nil
			}
			return nil, 0, nil, err
		}
	}
}

func (ho *HTTPObfs) Read(b []byte) (int, error) {
	ho.rMu.Lock()
	defer ho.rMu.Unlock()
	if ho.buf != nil {
		n := copy(b, ho.buf[ho.offset:])
		ho.offset += n
		if ho.offset == len(ho.buf) {
			// ho.buf is a slice of the append-grown headerBuf, not a pool buffer.
			ho.buf = nil
		}
		return n, nil
	}

	if ho.firstResponse {
		orig, bodyStart, readErr, headerErr := ho.readFirstResponseLocked()
		if headerErr != nil {
			return 0, headerErr
		}
		if body := orig[bodyStart:]; len(body) > 0 {
			copied := copy(b, body)
			if len(body) > copied {
				ho.buf = orig
				ho.offset = bodyStart + copied
			}
			return copied, nil
		}
		if readErr != nil {
			return 0, readErr
		}
	}
	return ho.Conn.Read(b)
}

// WriteTo implements io.WriterTo: after consuming the one-time HTTP response
// header and draining any buffered body prefix, it delegates directly to
// netproxy.CopyPooledOrSplice so plain TCP relays can use splice(2).
func (ho *HTTPObfs) WriteTo(w io.Writer) (int64, error) {
	ho.rMu.Lock()
	var total int64
	if ho.buf != nil {
		n, err := w.Write(ho.buf[ho.offset:])
		total += int64(n)
		ho.offset += n
		if ho.offset == len(ho.buf) {
			ho.buf = nil
			ho.offset = 0
		}
		if err != nil {
			ho.rMu.Unlock()
			return total, err
		}
		if ho.buf != nil {
			ho.rMu.Unlock()
			return total, io.ErrShortWrite
		}
	}
	if ho.firstResponse {
		orig, bodyStart, readErr, headerErr := ho.readFirstResponseLocked()
		if headerErr != nil {
			ho.rMu.Unlock()
			if errors.Is(headerErr, io.EOF) {
				return total, nil
			}
			return total, headerErr
		}
		if body := orig[bodyStart:]; len(body) > 0 {
			nw, werr := w.Write(body)
			total += int64(nw)
			if nw < len(body) {
				ho.buf = orig
				ho.offset = bodyStart + nw
				ho.rMu.Unlock()
				if werr != nil {
					return total, werr
				}
				return total, io.ErrShortWrite
			}
			if werr != nil {
				ho.rMu.Unlock()
				return total, werr
			}
		}
		if readErr != nil {
			ho.rMu.Unlock()
			if errors.Is(readErr, io.EOF) {
				return total, nil
			}
			return total, readErr
		}
	}
	ho.rMu.Unlock()

	copied, err := netproxy.CopyPooledOrSplice(w, ho.Conn)
	return total + copied, err
}

func (ho *HTTPObfs) Write(b []byte) (int, error) {
	ho.wMu.Lock()
	defer ho.wMu.Unlock()
	if ho.writeBroken {
		return 0, ho.writeErr
	}
	if ho.firstRequest {
		host := ho.host
		hostPort := ho.port
		if h, p, err := net.SplitHostPort(host); err == nil {
			host = h
			if p != "" {
				hostPort = p
			}
		} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
		// Strip IPv6 zone identifiers (e.g. "fe80::1%eth0"): net/http rejects
		// unescaped '%' in URL hosts and peers cannot use local zone names.
		if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() != "" {
			host = ip.WithZone("").String()
		}
		urlHost := host
		if strings.Contains(urlHost, ":") {
			urlHost = "[" + urlHost + "]"
		}
		hostHeader := urlHost
		if hostPort != "" && hostPort != "80" {
			hostHeader = net.JoinHostPort(host, hostPort)
		}
		var randBytes [16]byte
		fastrand.Read(randBytes[:])
		var wsKey [24]byte
		base64.URLEncoding.Encode(wsKey[:], randBytes[:])
		var stackHdr [512]byte
		need := len(ho.path) + len(hostHeader) + len(b) + 160
		var reqBuf []byte
		var pooled bool
		if need <= len(stackHdr) {
			reqBuf = stackHdr[:0]
		} else {
			reqBuf = pool.GetBuffer(need)[:0]
			pooled = true
		}
		reqBuf = append(reqBuf, "GET "...)
		reqBuf = append(reqBuf, ho.path...)
		reqBuf = append(reqBuf, " HTTP/1.1\r\nHost: "...)
		reqBuf = append(reqBuf, hostHeader...)
		reqBuf = append(reqBuf, "\r\nUser-Agent: curl/7."...)
		reqBuf = strconv.AppendUint(reqBuf, uint64(fastrand.Intn(87)), 10)
		reqBuf = append(reqBuf, '.')
		reqBuf = strconv.AppendUint(reqBuf, uint64(fastrand.Intn(2)), 10)
		reqBuf = append(reqBuf, "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "...)
		reqBuf = append(reqBuf, wsKey[:]...)
		reqBuf = append(reqBuf, "\r\nContent-Length: "...)
		reqBuf = strconv.AppendUint(reqBuf, uint64(len(b)), 10)
		reqBuf = append(reqBuf, "\r\n\r\n"...)
		reqBuf = append(reqBuf, b...)
		written, err := iout.WriteFull(ho.Conn, reqBuf)
		if pooled {
			pool.PutBuffer(reqBuf)
		}
		if err != nil {
			if written > 0 {
				ho.writeBroken = true
				ho.writeErr = err
			}
			return 0, err
		}
		ho.firstRequest = false
		return len(b), nil
	}

	return ho.Conn.Write(b)
}

// NewHTTPObfs return a HTTPObfs
func NewHTTPObfs(conn net.Conn, host string, port string, path string) net.Conn {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return &HTTPObfs{
		Conn:          conn,
		firstRequest:  true,
		firstResponse: true,
		host:          host,
		port:          port,
		path:          path,
	}
}
