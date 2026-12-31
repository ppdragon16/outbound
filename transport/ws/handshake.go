package ws

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/pool"
)

const (
	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	handshakeRespInitSize  = 4096
	maxHandshakeHeaderSize = 64 << 10
)

var (
	crlfcrlf          = []byte("\r\n\r\n")
	crlf              = crlfcrlf[:2]
	http11Bytes       = []byte("HTTP/1.1")
	code101Bytes      = []byte("101")
	hdrUpgrade        = []byte("Upgrade")
	hdrConnection     = []byte("Connection")
	hdrAccept         = []byte("Sec-WebSocket-Accept")
	hdrExtensions     = []byte("Sec-WebSocket-Extensions")
	tokWebSocket      = []byte("websocket")
	tokUpgrade        = []byte("upgrade")
)

// ErrBadHandshake is returned when the server's HTTP Upgrade response is not a
// valid RFC 6455 101 Switching Protocols reply.
var ErrBadHandshake = errors.New("websocket: bad handshake")

func wsDialAddr(u *url.URL) string {
	host := u.Host
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	port := "80"
	if u.Scheme == "wss" {
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port)
}

func computeAcceptKey(secKey []byte) [28]byte {
	var in [24 + len(wsGUID)]byte
	n := copy(in[:], secKey)
	n += copy(in[n:], wsGUID)
	sum := sha1.Sum(in[:n])
	var accept [28]byte
	base64.StdEncoding.Encode(accept[:], sum[:])
	return accept
}

func isReservedUpgradeHeader(key string) bool {
	return strings.EqualFold(key, "Host") ||
		strings.EqualFold(key, "Upgrade") ||
		strings.EqualFold(key, "Connection") ||
		strings.EqualFold(key, "Sec-WebSocket-Key") ||
		strings.EqualFold(key, "Sec-WebSocket-Version")
}

func isValidHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= 0x20 || c >= 0x7f || c == ':' {
			return false
		}
	}
	return true
}

func hasCRLF(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}

func bytesHeaderContainsToken(value, token []byte) bool {
	for len(value) > 0 {
		var part []byte
		if idx := bytes.IndexByte(value, ','); idx >= 0 {
			part = value[:idx]
			value = value[idx+1:]
		} else {
			part = value
			value = nil
		}
		if bytes.EqualFold(bytes.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// handshake performs the RFC 6455 HTTP/1.1 Upgrade over raw using pooled
// scratch buffers. Any bytes received after the response header terminator are
// transferred directly into the returned *conn without copying.
func handshake(ctx context.Context, raw net.Conn, reqURI, defaultHost string, hdr http.Header) (*conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	host := defaultHost
	if hdr != nil {
		if h := hdr.Get("Host"); h != "" {
			host = h
		}
	}
	if hasCRLF(reqURI) {
		return nil, fmt.Errorf("%w: invalid request URI", ErrBadHandshake)
	}
	if hasCRLF(host) {
		return nil, fmt.Errorf("%w: invalid Host header", ErrBadHandshake)
	}

	const (
		reqPfx1 = "GET "
		reqPfx2 = " HTTP/1.1\r\nHost: "
		reqPfx3 = "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "
		reqPfx4 = "\r\nSec-WebSocket-Version: 13\r\n"
	)

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("websocket: generate key: %w", err)
	}
	var secKey [24]byte
	base64.StdEncoding.Encode(secKey[:], nonce[:])
	expectedAccept := computeAcceptKey(secKey[:])

	reqLen := len(reqPfx1) + len(reqURI) + len(reqPfx2) + len(host) + len(reqPfx3) + len(secKey) + len(reqPfx4) + 2
	for k, vals := range hdr {
		if isReservedUpgradeHeader(k) {
			continue
		}
		if !isValidHeaderName(k) {
			return nil, fmt.Errorf("%w: invalid header name %q", ErrBadHandshake, k)
		}
		for _, v := range vals {
			if hasCRLF(v) {
				return nil, fmt.Errorf("%w: invalid header value for %q", ErrBadHandshake, k)
			}
			reqLen += len(k) + 2 + len(v) + 2
		}
	}

	reqBuf := pool.GetBuffer(reqLen)[:0]
	reqBuf = append(reqBuf, reqPfx1...)
	reqBuf = append(reqBuf, reqURI...)
	reqBuf = append(reqBuf, reqPfx2...)
	reqBuf = append(reqBuf, host...)
	reqBuf = append(reqBuf, reqPfx3...)
	reqBuf = append(reqBuf, secKey[:]...)
	reqBuf = append(reqBuf, reqPfx4...)
	for k, vals := range hdr {
		if isReservedUpgradeHeader(k) {
			continue
		}
		for _, v := range vals {
			reqBuf = append(reqBuf, k...)
			reqBuf = append(reqBuf, ':', ' ')
			reqBuf = append(reqBuf, v...)
			reqBuf = append(reqBuf, '\r', '\n')
		}
	}
	reqBuf = append(reqBuf, '\r', '\n')

	dl, hasDeadline := ctx.Deadline()
	if hasDeadline {
		_ = raw.SetDeadline(dl)
	}

	_, writeErr := iout.WriteFull(raw, reqBuf)
	pool.PutBuffer(reqBuf)
	if writeErr != nil {
		return nil, writeErr
	}

	respBuf := pool.GetBuffer(handshakeRespInitSize)
	n := 0
	hdrEnd := -1
	var trailingErr error
	for {
		if n == len(respBuf) {
			if len(respBuf) >= maxHandshakeHeaderSize {
				pool.PutBuffer(respBuf)
				return nil, fmt.Errorf("%w: response headers exceed %d bytes", ErrBadHandshake, maxHandshakeHeaderSize)
			}
			next := pool.GetBuffer(min(len(respBuf)*2, maxHandshakeHeaderSize))
			copy(next, respBuf[:n])
			pool.PutBuffer(respBuf)
			respBuf = next
		}
		rn, rerr := raw.Read(respBuf[n:])
		if rn > 0 {
			searchStart := max(0, n-3)
			n += rn
			if idx := bytes.Index(respBuf[searchStart:n], crlfcrlf); idx >= 0 {
				hdrEnd = searchStart + idx
				trailingErr = rerr
				break
			}
		}
		if rerr != nil {
			pool.PutBuffer(respBuf)
			return nil, rerr
		}
	}

	if err := validateHandshakeResponse(respBuf[:hdrEnd], expectedAccept[:]); err != nil {
		pool.PutBuffer(respBuf)
		return nil, err
	}

	if hasDeadline {
		_ = raw.SetDeadline(time.Time{})
	}

	bodyStart := hdrEnd + len(crlfcrlf)
	if bodyStart == n {
		pool.PutBuffer(respBuf)
		c := newConn(raw, nil, 0, 0)
		c.readErr = trailingErr
		return c, nil
	}
	c := newConn(raw, respBuf, bodyStart, n)
	c.readErr = trailingErr
	return c, nil
}

func validateHandshakeResponse(hdrBytes, expectedAccept []byte) error {
	lineEnd := bytes.Index(hdrBytes, crlf)
	var statusLine []byte
	var rest []byte
	if lineEnd < 0 {
		statusLine = hdrBytes
	} else {
		statusLine = hdrBytes[:lineEnd]
		rest = hdrBytes[lineEnd+2:]
	}

	// Expected status line: "HTTP/1.1 101 ..."
	sp1 := bytes.IndexByte(statusLine, ' ')
	if sp1 < 0 {
		return fmt.Errorf("%w: malformed status line %q", ErrBadHandshake, statusLine)
	}
	proto := statusLine[:sp1]
	afterProto := bytes.TrimLeft(statusLine[sp1+1:], " ")
	var code []byte
	if sp2 := bytes.IndexByte(afterProto, ' '); sp2 >= 0 {
		code = afterProto[:sp2]
	} else {
		code = afterProto
	}
	if !bytes.Equal(proto, http11Bytes) || !bytes.Equal(code, code101Bytes) {
		return fmt.Errorf("%w: %s", ErrBadHandshake, statusLine)
	}

	var gotUpgrade, gotConn, gotAccept bool
	for len(rest) > 0 {
		var line []byte
		if idx := bytes.Index(rest, crlf); idx >= 0 {
			line = rest[:idx]
			rest = rest[idx+2:]
		} else {
			line = rest
			rest = nil
		}
		if len(line) == 0 {
			continue
		}
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := bytes.TrimSpace(line[:colon])
		val := bytes.TrimSpace(line[colon+1:])
		switch {
		case bytes.EqualFold(name, hdrUpgrade):
			if bytesHeaderContainsToken(val, tokWebSocket) {
				gotUpgrade = true
			}
		case bytes.EqualFold(name, hdrConnection):
			if bytesHeaderContainsToken(val, tokUpgrade) {
				gotConn = true
			}
		case bytes.EqualFold(name, hdrAccept):
			if gotAccept || !bytes.Equal(val, expectedAccept) {
				return fmt.Errorf("%w: invalid or duplicate Sec-WebSocket-Accept", ErrBadHandshake)
			}
			gotAccept = true
		case bytes.EqualFold(name, hdrExtensions):
			if len(val) > 0 {
				return fmt.Errorf("%w: unexpected Sec-WebSocket-Extensions: %s", ErrBadHandshake, val)
			}
		}
	}

	if !gotUpgrade || !gotConn || !gotAccept {
		return fmt.Errorf("%w: missing or invalid upgrade headers (upgrade=%v connection=%v accept=%v)", ErrBadHandshake, gotUpgrade, gotConn, gotAccept)
	}
	return nil
}
