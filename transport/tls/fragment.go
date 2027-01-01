package tls

import (
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
)

// FragmentConfig holds parsed TLS ClientHello fragmentation parameters.
type FragmentConfig struct {
	Enabled     bool
	MinLength   int64
	MaxLength   int64
	MinInterval int64
	MaxInterval int64
}

// ParseFragmentConfig parses fragmentation range settings from option when
// enabled is true.
func ParseFragmentConfig(enabled bool, option *dialer.ExtraOption) (FragmentConfig, error) {
	if !enabled || option == nil || !option.TlsFragment {
		return FragmentConfig{}, nil
	}
	fragLen := option.TlsFragmentLength
	if fragLen == "" {
		fragLen = "50-100"
	}
	minLen, maxLen, err := ParseFragmentRange(fragLen)
	if err != nil {
		return FragmentConfig{}, err
	}
	fragInterval := option.TlsFragmentInterval
	if fragInterval == "" {
		fragInterval = "10-20"
	}
	minInterval, maxInterval, err := ParseFragmentRange(fragInterval)
	if err != nil {
		return FragmentConfig{}, err
	}
	return FragmentConfig{
		Enabled:     true,
		MinLength:   minLen,
		MaxLength:   maxLen,
		MinInterval: minInterval,
		MaxInterval: maxInterval,
	}, nil
}

// Wrap wraps conn in a FragmentConn when fragmentation is enabled.
func (fc FragmentConfig) Wrap(conn net.Conn) net.Conn {
	if !fc.Enabled {
		return conn
	}
	return NewFragmentConn(conn, fc.MinLength, fc.MaxLength, fc.MinInterval, fc.MaxInterval)
}

// ParseFragmentRange parses a "min-max" non-negative integer range string.
func ParseFragmentRange(str string) (min, max int64, err error) {
	stringArr := strings.Split(str, "-")
	if len(stringArr) != 2 {
		return 0, 0, fmt.Errorf("invalid range: %s", str)
	}
	min, err = strconv.ParseInt(stringArr[0], 10, 64)
	if err != nil {
		return 0, 0, err
	}
	max, err = strconv.ParseInt(stringArr[1], 10, 64)
	if err != nil {
		return 0, 0, err
	}
	if min < 0 || max < min {
		return 0, 0, fmt.Errorf("invalid range: %s", str)
	}
	return min, max, nil
}

type FragmentConn struct {
	net.Conn
	done        atomic.Bool
	maxLength   int64
	minLength   int64
	maxInterval int64
	minInterval int64
}

func NewFragmentConn(conn net.Conn, minLength, maxLength, minInterval, maxInterval int64) *FragmentConn {
	return &FragmentConn{
		Conn:        conn,
		maxLength:   maxLength,
		minLength:   minLength,
		maxInterval: maxInterval,
		minInterval: minInterval,
	}
}

func (f *FragmentConn) CloseWrite() error {
	return netproxy.ForwardCloseWrite(f.Conn)
}

func (f *FragmentConn) Upstream() any { return f.Conn }

func (f *FragmentConn) WriteTo(w io.Writer) (int64, error) {
	return netproxy.CopyPooledOrSplice(w, f.Conn)
}

func (f *FragmentConn) Write(b []byte) (n int, err error) {
	if f.done.Load() || len(b) == 0 {
		return f.Conn.Write(b)
	}
	// ApplicationData ends the handshake; stop inspecting all future writes.
	if b[0] == 23 {
		f.done.Store(true)
		return f.Conn.Write(b)
	}
	// Only fragment exact plaintext ClientHello records (type=22, version=0x03xx,
	// handshake_type=1, hsLen+4==recordPayloadLen). Any non-ClientHello handshake
	// record (such as TLS 1.2 encrypted Finished) disables fragmentation so
	// ciphertext/MAC is never split across multiple TLS records.
	if b[0] == 22 && len(b) > 5 && b[5] != 1 {
		f.done.Store(true)
		return f.Conn.Write(b)
	}
	if len(b) < 9 || b[0] != 22 || b[1] != 0x03 || b[5] != 1 {
		return f.Conn.Write(b)
	}
	recordLen := 5 + ((int(b[3]) << 8) | int(b[4]))
	hsLen := (int(b[6]) << 16) | (int(b[7]) << 8) | int(b[8])
	if len(b) < recordLen || hsLen+4 != recordLen-5 {
		return f.Conn.Write(b)
	}
	data := b[5:recordLen]
	if f.maxInterval == 0 {
		var hello pool.PooledBuffer
		defer hello.Reset()
		minFrag := max(int(f.minLength), 1)
		estFrags := (len(data) + minFrag - 1) / minFrag
		hello.Grow(len(data) + 5*estFrags)
		for from := 0; from < len(data); {
			step := int(randBetween(f.minLength, f.maxLength))
			if step < 1 {
				step = 1
			}
			to := min(len(data), from+step)
			l := to - from
			hello.Write([]byte{b[0], b[1], b[2], byte(l >> 8), byte(l)})
			hello.Write(data[from:to])
			from = to
		}
		if _, err := f.Conn.Write(hello.Bytes()); err != nil {
			return 0, err
		}
	} else {
		maxFrag := max(int(f.maxLength), int(f.minLength), 1)
		buf := pool.GetBuffer(5 + min(len(data), maxFrag))
		defer pool.PutBuffer(buf)
		for from := 0; ; {
			step := int(randBetween(f.minLength, f.maxLength))
			if step < 1 {
				step = 1
			}
			to := min(len(data), from+step)
			copy(buf[:3], b)
			copy(buf[5:], data[from:to])
			l := to - from
			from = to
			buf[3] = byte(l >> 8)
			buf[4] = byte(l)
			if _, err := f.Conn.Write(buf[:5+l]); err != nil {
				return 0, err
			}
			if from == len(data) {
				break
			}
			time.Sleep(time.Duration(randBetween(f.minInterval, f.maxInterval)) * time.Millisecond)
		}
	}
	if len(b) > recordLen {
		if _, err := f.Conn.Write(b[recordLen:]); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}
