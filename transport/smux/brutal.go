package smux

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"syscall"
)

const (
	BrutalExchangeDomain = "_BrutalBwExchange"
	BrutalMinSpeedBPS    = 65536
)

// BrutalConfig configures optional Linux TCP Brutal bandwidth exchange on sing-mux.
type BrutalConfig struct {
	Enabled    bool
	SendBPS    uint64
	ReceiveBPS uint64
}

func writeBrutalRequest(w io.Writer, receiveBPS uint64) error {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], receiveBPS)
	_, err := w.Write(buf[:])
	return err
}

func readBrutalResponse(r io.Reader) (uint64, error) {
	var okBuf [1]byte
	if _, err := io.ReadFull(r, okBuf[:]); err != nil {
		return 0, err
	}
	if okBuf[0] != 0 {
		var bpsBuf [8]byte
		if _, err := io.ReadFull(r, bpsBuf[:]); err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint64(bpsBuf[:]), nil
	}
	msg, err := readUvarintError(r)
	if err != nil {
		return 0, err
	}
	return 0, errors.New("brutal remote error: " + string(msg))
}

func unwrapSyscallConn(conn net.Conn) (syscall.Conn, bool) {
	var cur any = conn
	for range 32 {
		if cur == nil {
			return nil, false
		}
		if sc, ok := cur.(syscall.Conn); ok {
			return sc, true
		}
		if up, ok := cur.(interface{ Upstream() any }); ok {
			next := up.Upstream()
			if next == cur {
				return nil, false
			}
			cur = next
			continue
		}
		if nc, ok := cur.(interface{ NetConn() net.Conn }); ok {
			next := nc.NetConn()
			if next == cur {
				return nil, false
			}
			cur = next
			continue
		}
		return nil, false
	}
	return nil, false
}
