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

	handshakeReqInitSize   = 1024
	handshakeRespInitSize  = 4096
	maxHandshakeHeaderSize = 64 << 10
)

var crlfcrlf = []byte("\r\n\r\n")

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
	h := sha1.New()
	_, _ = h.Write(secKey)
	_, _ = h.Write([]byte(wsGUID))
	var sum [sha1.Size]byte
	h.Sum(sum[:0])
	var accept [28]byte
	base64.StdEncoding.Encode(accept[:], sum[:])
	return accept
}

func appendPooled(buf []byte, data []byte) []byte {
	if len(buf)+len(data) <= cap(buf) {
		return append(buf, data...)
	}
	need := len(buf) + len(data)
	nextCap := cap(buf) * 2
	if nextCap < need {
		nextCap = need
	}
	next := pool.GetBuffer(nextCap)[:len(buf)]
	copy(next, buf)
	pool.PutBuffer(buf)
	return append(next, data...)
}

func appendPooledString(buf []byte, s string) []byte {
	if len(buf)+len(s) <= cap(buf) {
		return append(buf, s...)
	}
	need := len(buf) + len(s)
	nextCap := cap(buf) * 2
	if nextCap < need {
		nextCap = need
	}
	next := pool.GetBuffer(nextCap)[:len(buf)]
	copy(next, buf)
	pool.PutBuffer(buf)
	return append(next, s...)
}

func isReservedUpgradeHeader(key string) bool {
	return strings.EqualFold(key, "Host") ||
		strings.EqualFold(key, "Upgrade") ||
		strings.EqualFold(key, "Connection") ||
		strings.EqualFold(key, "Sec-WebSocket-Key") ||
		strings.EqualFold(key, "Sec-WebSocket-Version")
}

func headerContainsToken(value, token string) bool {
	for part := range strings.SplitSeq(value, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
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

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("websocket: generate key: %w", err)
	}
	var secKey [24]byte
	base64.StdEncoding.Encode(secKey[:], nonce[:])
	expectedAccept := computeAcceptKey(secKey[:])

	host := defaultHost
	if hdr != nil {
		if h := hdr.Get("Host"); h != "" {
			host = h
		}
	}

	reqBuf := pool.GetBuffer(handshakeReqInitSize)[:0]
	reqBuf = appendPooledString(reqBuf, "GET ")
	reqBuf = appendPooledString(reqBuf, reqURI)
	reqBuf = appendPooledString(reqBuf, " HTTP/1.1\r\nHost: ")
	reqBuf = appendPooledString(reqBuf, host)
	reqBuf = appendPooledString(reqBuf, "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ")
	reqBuf = appendPooled(reqBuf, secKey[:])
	reqBuf = appendPooledString(reqBuf, "\r\nSec-WebSocket-Version: 13\r\n")
	for k, vals := range hdr {
		if isReservedUpgradeHeader(k) {
			continue
		}
		for _, v := range vals {
			reqBuf = appendPooledString(reqBuf, k)
			reqBuf = appendPooledString(reqBuf, ": ")
			reqBuf = appendPooledString(reqBuf, v)
			reqBuf = appendPooledString(reqBuf, "\r\n")
		}
	}
	reqBuf = appendPooledString(reqBuf, "\r\n")

	if dl, ok := ctx.Deadline(); ok {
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

	_ = raw.SetDeadline(time.Time{})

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
	lineEnd := bytes.Index(hdrBytes, []byte("\r\n"))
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
	if string(proto) != "HTTP/1.1" || string(code) != "101" {
		return fmt.Errorf("%w: %s", ErrBadHandshake, statusLine)
	}

	var gotUpgrade, gotConn, gotAccept bool
	for len(rest) > 0 {
		var line []byte
		if idx := bytes.Index(rest, []byte("\r\n")); idx >= 0 {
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
		name := strings.TrimSpace(string(line[:colon]))
		val := strings.TrimSpace(string(line[colon+1:]))
		switch {
		case strings.EqualFold(name, "Upgrade"):
			if headerContainsToken(val, "websocket") {
				gotUpgrade = true
			}
		case strings.EqualFold(name, "Connection"):
			if headerContainsToken(val, "upgrade") {
				gotConn = true
			}
		case strings.EqualFold(name, "Sec-WebSocket-Accept"):
			if bytes.Equal([]byte(val), expectedAccept) {
				gotAccept = true
			}
		}
	}

	if !gotUpgrade || !gotConn || !gotAccept {
		return fmt.Errorf("%w: missing or invalid upgrade headers (upgrade=%v connection=%v accept=%v)", ErrBadHandshake, gotUpgrade, gotConn, gotAccept)
	}
	return nil
}
