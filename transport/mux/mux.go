package mux

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

// Mux is a TCP multiplexing dialer compatible with Xray-core's mux protocol.
// It maintains a pool of sessions, each carrying multiple virtual connections
// (streams) over a single TCP connection, distinguished by session ID.
type Mux struct {
	protocol.StatelessDialer
	Addr           string
	PassthroughUdp bool

	// Concurrency is the max number of streams per session. 0 means unlimited.
	// When all sessions are full, a new physical connection is created.
	Concurrency int

	// IdleTimeout is the duration a session stays alive after its last stream
	// closes. 0 means sessions live forever.
	IdleTimeout time.Duration

	lifecycleMu sync.Mutex
	mu          sync.Mutex
	closed      bool
	sessions    []*session
}

func (s *Mux) Connect() error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if s.ParentDialer != nil {
		if err := s.ParentDialer.Connect(); err != nil {
			return err
		}
	}
	s.mu.Lock()
	s.closed = false
	s.mu.Unlock()
	return nil
}

func (s *Mux) Disconnect() error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	s.mu.Lock()
	s.closed = true
	sessions := s.sessions
	s.sessions = nil
	s.mu.Unlock()
	for _, sess := range sessions {
		_ = sess.Close()
	}
	if s.ParentDialer != nil {
		return s.ParentDialer.Disconnect()
	}
	return nil
}

func (s *Mux) Alive() bool {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return false
	}
	return s.StatelessDialer.Alive()
}

func (s *Mux) DialContext(ctx context.Context, network, addr string) (c net.Conn, err error) {
	switch network {
	case "tcp", "udp":
		if network == "udp" && s.PassthroughUdp {
			return s.ParentDialer.DialContext(ctx, network, addr)
		}

		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("[Mux]: invalid addr %s: %w", addr, err)
		}
		portU64, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("[Mux]: invalid port %s: %w", portStr, err)
		}
		port := int(portU64)

		if len(host) > 255 {
			isIP := false
			if common.CouldBeIP(host) {
				if _, ipErr := netip.ParseAddr(host); ipErr == nil {
					isIP = true
				}
			}
			if !isIP {
				return nil, fmt.Errorf("[Mux]: dial to %s: domain name too long: %d", s.Addr, len(host))
			}
		}

		// Retry once: if openStream fails (session dead), getSession
		// will skip the writeFailed session and give us a fresh one.
		var lastErr error
		for range 2 {
			sess, err := s.getSession(ctx)
			if err != nil {
				return nil, fmt.Errorf("[Mux]: dial to %s: %w", s.Addr, err)
			}
			stream, err := sess.openStream(network, host, port)
			if err == nil {
				return stream, nil
			}
			lastErr = err
		}
		return nil, fmt.Errorf("[Mux]: dial to %s: open stream failed: %w", s.Addr, lastErr)
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func (s *Mux) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	if s.PassthroughUdp {
		return s.ParentDialer.ListenPacket(ctx, addr)
	}
	return nil, fmt.Errorf("%w: mux+udp", netproxy.UnsupportedTunnelTypeError)
}

func (s *Mux) getSession(ctx context.Context) (*session, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}

	// Prune closed/failed sessions while searching for a usable one.
	// Cap effective concurrency at 65535 (the uint16 stream ID space 1..65535)
	// so an exhausted session is skipped in favor of dialing a new one.
	const maxSessionStreams = 65535
	maxStreams := maxSessionStreams
	if s.Concurrency > 0 && s.Concurrency < maxStreams {
		maxStreams = s.Concurrency
	}
	alive := s.sessions[:0]
	var candidate *session
	for _, sess := range s.sessions {
		if sess.IsClosed() {
			continue
		}
		alive = append(alive, sess)
		if candidate == nil && !sess.IsWriteFailed() && sess.ActiveStreams() < maxStreams {
			candidate = sess
		}
	}
	clear(s.sessions[len(alive):])
	s.sessions = alive
	if candidate != nil {
		s.mu.Unlock()
		return candidate, nil
	}
	s.mu.Unlock()

	// No available session — dial outside s.mu so other callers are not blocked.
	conn, err := s.ParentDialer.DialContext(ctx, "tcp", s.Addr)
	if err != nil {
		return nil, err
	}

	sess := newSession(conn, s.IdleTimeout)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = sess.Close()
		return nil, net.ErrClosed
	}
	s.sessions = append(s.sessions, sess)
	s.mu.Unlock()
	return sess, nil
}
