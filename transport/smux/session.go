package smux

import (
	"fmt"
	"net"

	smuxcore "github.com/daeuniverse/outbound/transport/smux/smux"
	"github.com/daeuniverse/outbound/transport/smux/yamux"
)

type muxSession interface {
	OpenStream() (net.Conn, error)
	NumStreams() int
	IsClosed() bool
	IsStreamIDFull() bool
	Close() error
	SetOnIdle(fn func())
}

type smuxSession struct {
	*smuxcore.Session
}

func wrapSmuxSession(s *smuxcore.Session) muxSession {
	return &smuxSession{Session: s}
}

func (s *smuxSession) OpenStream() (net.Conn, error) {
	return s.Session.OpenStream()
}

func (s *smuxSession) SetOnIdle(fn func()) {
	s.Session.OnIdle = fn
}

type yamuxSession struct {
	*yamux.Session
}

func (s *yamuxSession) OpenStream() (net.Conn, error) {
	return s.Session.OpenStream()
}

func newClientSession(conn net.Conn, proto byte) (muxSession, error) {
	switch proto {
	case ProtocolSmux:
		// KeepAliveTimeout must be 0 here: an smux v1 peer never replies to NOP
		// and sing-box sends nothing on an idle session, so the default 30s
		// "no frame received → close" check reaps healthy idle sessions. With
		// MinSpare pre-warm that turned into a ~15 dials/min re-dial loop in
		// production. The 10s NOP stays on as a write-error liveness probe and
		// NAT refresh; a real peer close still arrives as FIN/RST via recvLoop.
		cfg := *smuxcore.DefaultConfig
		cfg.KeepAliveTimeout = 0
		sess, err := smuxcore.Client(conn, &cfg)
		if err != nil {
			return nil, err
		}
		return wrapSmuxSession(sess), nil
	case ProtocolYAMux:
		return &yamuxSession{Session: yamux.Client(conn)}, nil
	case ProtocolH2Mux:
		return newH2MuxClient(conn)
	default:
		return nil, fmt.Errorf("smux: unsupported protocol %d", proto)
	}
}
