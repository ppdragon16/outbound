// from https://github.com/Dreamacro/clash/blob/master/component/simple-obfs/http.go

package simpleobfs

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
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

// maxResponseHeaderSize bounds how many terminator-less bytes the first
// response may accumulate before the peer is declared misbehaving.
const maxResponseHeaderSize = 8192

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
	for {
		// The "\r\n\r\n"-terminated header may straddle TCP segments, and a
		// single read can carry the complete header plus kilobytes of body.
		// Search the joined buffer BEFORE applying the size bound so a
		// terminator hit with trailing body is not rejected as oversized.
		buf := pool.GetBuffer(1 << 15)
		n, err := ho.Conn.Read(buf)
		if n > 0 {
			ho.headerBuf = append(ho.headerBuf, buf[:n]...)
		}
		pool.PutBuffer(buf)
		if n > 0 {
			if idx := bytes.Index(ho.headerBuf, []byte("\r\n\r\n")); idx != -1 {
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
		req, err := http.NewRequest("GET", fmt.Sprintf("http://%s%s", urlHost, ho.path), bytes.NewBuffer(b[:]))
		if err != nil {
			return 0, err
		}
		req.Header.Set("User-Agent", fmt.Sprintf("curl/7.%d.%d", fastrand.Int()%87, fastrand.Int()%2))
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Connection", "Upgrade")
		if hostPort != "" && hostPort != "80" {
			req.Host = net.JoinHostPort(host, hostPort)
		}
		randBytes := make([]byte, 16)
		fastrand.Read(randBytes)
		req.Header.Set("Sec-WebSocket-Key", base64.URLEncoding.EncodeToString(randBytes))
		req.ContentLength = int64(len(b))
		var reqBuf bytes.Buffer
		if err = req.Write(&reqBuf); err != nil {
			return 0, err
		}
		written, err := iout.WriteFull(ho.Conn, reqBuf.Bytes())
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
