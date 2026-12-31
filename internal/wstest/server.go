package wstest

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

const (
	OpContinuation byte = 0x0
	OpText         byte = 0x1
	OpBinary       byte = 0x2
	OpClose        byte = 0x8
	OpPing         byte = 0x9
	OpPong         byte = 0xA

	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

// ServerConn is a minimal RFC 6455 server connection for tests.
type ServerConn struct {
	net.Conn
	br *bufio.Reader
}

// Upgrade hijacks w and completes an RFC 6455 server handshake.
func Upgrade(w http.ResponseWriter, r *http.Request) (*ServerConn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "missing upgrade", http.StatusBadRequest)
		return nil, errors.New("wstest: missing Upgrade: websocket")
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		http.Error(w, "missing key", http.StatusBadRequest)
		return nil, errors.New("wstest: missing Sec-WebSocket-Key")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("wstest: response writer does not implement http.Hijacker")
	}
	raw, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	h := sha1.New()
	_, _ = io.WriteString(h, key)
	_, _ = io.WriteString(h, wsGUID)
	accept := base64.StdEncoding.EncodeToString(h.Sum(nil))

	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := io.WriteString(raw, resp); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return &ServerConn{Conn: raw, br: rw.Reader}, nil
}

// ReadFrame reads a single RFC 6455 client-to-server frame (unmasking payload).
func (c *ServerConn) ReadFrame() (fin bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(c.br, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	fin = hdr[0]&0x80 != 0
	opcode = hdr[0] & 0x0F
	masked := hdr[1]&0x80 != 0
	if !masked {
		return false, 0, nil, errors.New("wstest: client frame not masked")
	}
	plen := uint64(hdr[1] & 0x7F)
	switch plen {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		plen = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		plen = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if _, err = io.ReadFull(c.br, mask[:]); err != nil {
		return false, 0, nil, err
	}
	payload = make([]byte, plen)
	if plen > 0 {
		if _, err = io.ReadFull(c.br, payload); err != nil {
			return false, 0, nil, err
		}
		for i := range payload {
			payload[i] ^= mask[i&3]
		}
	}
	return fin, opcode, payload, nil
}

// ReadMessage reassembles fragmented client data frames and ignores control frames.
func (c *ServerConn) ReadMessage() (byte, []byte, error) {
	var msgOp byte
	var out []byte
	for {
		fin, op, data, err := c.ReadFrame()
		if err != nil {
			return 0, nil, err
		}
		if op == OpClose {
			return OpClose, data, io.EOF
		}
		if op == OpPing {
			_ = c.WriteFrame(true, OpPong, data)
			continue
		}
		if op == OpPong {
			continue
		}
		if op != OpContinuation {
			msgOp = op
		}
		out = append(out, data...)
		if fin {
			return msgOp, out, nil
		}
	}
}

// WriteFrame sends a single unmasked server-to-client RFC 6455 frame.
func (c *ServerConn) WriteFrame(fin bool, opcode byte, payload []byte) error {
	var hdr [10]byte
	b0 := opcode & 0x0F
	if fin {
		b0 |= 0x80
	}
	hdr[0] = b0
	n := 2
	switch l := len(payload); {
	case l <= 125:
		hdr[1] = byte(l)
	case l <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(l))
		n = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(l))
		n = 10
	}
	buf := make([]byte, n+len(payload))
	copy(buf, hdr[:n])
	copy(buf[n:], payload)
	if _, err := c.Conn.Write(buf); err != nil {
		return fmt.Errorf("wstest: write frame: %w", err)
	}
	return nil
}

// WriteMessage writes a single unfragmented server-to-client frame.
func (c *ServerConn) WriteMessage(opcode byte, payload []byte) error {
	return c.WriteFrame(true, opcode, payload)
}
