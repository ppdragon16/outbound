// Package yamux implements a minimal, pure-Go client and server compatible
// with the HashiCorp Yamux v0 multiplexing specification used by sing-mux.
package yamux

import (
	"encoding/binary"
	"errors"
)

const (
	protoVersion byte = 0
	headerSize        = 12

	typeData         byte = 0x0
	typeWindowUpdate byte = 0x1
	typePing         byte = 0x2
	typeGoAway       byte = 0x3

	flagSYN uint16 = 0x1
	flagACK uint16 = 0x2
	flagFIN uint16 = 0x4
	flagRST uint16 = 0x8

	goAwayNormal      uint32 = 0x0
	goAwayProtoErr    uint32 = 0x1
	goAwayInternalErr uint32 = 0x2

	initialStreamWindow uint32 = 256 * 1024
	maxFramePayload     uint32 = 32 * 1024
	maxIncomingDataLen  uint32 = initialStreamWindow
	maxCtrlQueueLen            = 4096
	acceptBacklog              = 128
	dataQueueSize              = 128
)

var (
	ErrSessionShutdown  = errors.New("yamux: session shutdown")
	ErrStreamsExhausted = errors.New("yamux: streams exhausted")
	ErrStreamReset      = errors.New("yamux: stream reset")
	ErrStreamClosed     = errors.New("yamux: stream closed")
	ErrInvalidVersion   = errors.New("yamux: invalid protocol version")
	ErrFrameTooLarge    = errors.New("yamux: incoming frame too large")
	ErrTimeout          = timeoutError{}
)

type timeoutError struct{}

func (timeoutError) Error() string   { return "yamux: i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

type header [headerSize]byte

func makeHeader(msgType byte, flags uint16, streamID, length uint32) header {
	var h header
	h[0] = protoVersion
	h[1] = msgType
	binary.BigEndian.PutUint16(h[2:4], flags)
	binary.BigEndian.PutUint32(h[4:8], streamID)
	binary.BigEndian.PutUint32(h[8:12], length)
	return h
}

func (h header) version() byte    { return h[0] }
func (h header) msgType() byte    { return h[1] }
func (h header) flags() uint16    { return binary.BigEndian.Uint16(h[2:4]) }
func (h header) streamID() uint32 { return binary.BigEndian.Uint32(h[4:8]) }
func (h header) length() uint32   { return binary.BigEndian.Uint32(h[8:12]) }
