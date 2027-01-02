// Package server implements a reference MASQUE proxy server (RFC 9298
// CONNECT-UDP + plain HTTP/3 CONNECT) on top of the http3 stack that
// outbound's masque client targets. It exists because no mainstream proxy
// core ships a masque *server* (sing-box/xray: none; mihomo: client only;
// Cloudflare WARP: token-bound), so self-hosting is the practical route.
//
// Protocol coverage matches protocol/masque's client:
//   - TCP: plain HTTP/3 CONNECT, :authority carries the target, raw bytes on
//     the stream after a 2xx response;
//   - UDP: extended CONNECT ("connect-udp") to
//     /.well-known/masque/udp/{host}/{port}/ (RFC 9298 section 3.2), payloads
//     as RFC 9297 HTTP datagrams with context id 0.
//
// Authentication is optional: set Config.Users or Config.Auth to enforce HTTP
// Basic Proxy-Authorization (407 Proxy Authentication Required on failure).
// Without either, gate callers at the network layer or via Config.AllowTarget.
package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/http3"

	"github.com/daeuniverse/outbound/common/quicwin"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/masque"
	"github.com/daeuniverse/outbound/protocol/tuic/congestion"
	quiccongestion "github.com/daeuniverse/quic-go/congestion"
	"github.com/daeuniverse/quic-go/quicvarint"
	utls "github.com/refraction-networking/utls"
)

const (
	connectUDPProtocol = "connect-udp"
	udpPathPrefix      = "/.well-known/masque/udp/"

	defaultIdleTimeout        = 5 * time.Minute
	defaultMaxIncomingStreams = int64(4096)
	dialTimeout               = 10 * time.Second
	halfCloseDrainTimeout     = 5 * time.Second
)

// Config customizes the server.
type Config struct {
	// Certificate is the TLS leaf served to clients. Serve requires it.
	Certificate utls.Certificate
	// IdleTimeout caps how long a UDP flow may stay silent before its relay
	// is torn down. Defaults to 5 minutes (the client's MaxIdleTimeout).
	IdleTimeout time.Duration
	// Users maps allowed Proxy-Authorization Basic usernames to passwords.
	// Checked in constant time using SHA-256 digests so neither username
	// existence nor password length leaks via timing. When both Users and Auth
	// are empty/nil, authentication is disabled.
	Users map[string]string
	// Auth, when non-nil, validates HTTP Basic Proxy-Authorization credentials.
	// If both Users and Auth are configured, either matching authorizes the
	// request.
	Auth func(username, password string) bool
	// AllowTarget, when non-nil, gates every proxy target; returning an
	// error rejects the request with 403. Without it every target is
	// allowed - an open relay.
	AllowTarget func(network string, addr netip.AddrPort) error
	// Logger receives per-connection warnings; nil logging is fine.
	Logger *slog.Logger
	// CongestionControl selects the relay's congestion controller for the
	// send direction (the client's download): "bbrv3" (default) or "bbr"
	// (BBRv1). Long-RTT or lossy paths sometimes do better on BBRv1.
	// "brutal" selects the fixed-rate Brutal sender and requires Bandwidth.
	CongestionControl string
	// Bandwidth is the Brutal target rate in Mbps (CongestionControl
	// "brutal" only). Zero falls back to the fair-share controller.
	Bandwidth uint64
	// InitialPacketSize sets the QUIC Initial packet size (path MTU budget) of
	// the server's connections. Zero keeps the safe protocol default (1280); a
	// larger value (e.g. 1452 on a 1500-MTU path) lets the relay carry the full
	// datagram budget from the first packet, but breaks the handshake with
	// clients whose path MTU cannot carry it.
	InitialPacketSize int
	// MaxIncomingStreams caps how many concurrent streams (CONNECT and
	// CONNECT-UDP flows) a client may have open on one connection. Zero
	// defaults to 4096; negative values pass through to quic-go.
	MaxIncomingStreams int64
	// ConnContext, when set, is called with each accepted QUIC connection,
	// mirroring http3.Server.ConnContext. Use it to tag request contexts with
	// connection state (e.g. for metrics).
	ConnContext func(ctx context.Context, c quic.Connection) context.Context
}

type hashedUser struct {
	userHash [sha256.Size]byte
	passHash [sha256.Size]byte
}

// Server is a masque proxy server. Create one with New, then Serve it on a
// UDP packet conn.
type Server struct {
	conf  Config
	users []hashedUser
	log   *slog.Logger
	h3    *http3.Server
	h12   *http.Server

	ctx    context.Context
	cancel context.CancelFunc
}

// New wraps the config into a ready-to-serve server.
func New(conf Config) (*Server, error) {
	if conf.IdleTimeout <= 0 {
		conf.IdleTimeout = defaultIdleTimeout
	}
	if conf.Logger == nil {
		conf.Logger = slog.New(slog.DiscardHandler)
	}
	if conf.MaxIncomingStreams == 0 {
		conf.MaxIncomingStreams = defaultMaxIncomingStreams
	}
	// Mirror the client's transport tuning: the relay carries whatever the
	// peer sends, and the default cubic controller plus small windows cap a
	// long-RTT path far below the line rate.
	win := quicwin.ForRxBytesPerSec(0)
	baseQuicConf := &quic.Config{
		Allow0RTT:                      true,
		EnableDatagrams:                true,
		InitialStreamReceiveWindow:     win.InitialStream,
		MaxStreamReceiveWindow:         win.MaxStream,
		InitialConnectionReceiveWindow: win.InitialConn,
		MaxConnectionReceiveWindow:     win.MaxConn,
		KeepAlivePeriod:                10 * time.Second,
		MaxIncomingStreams:             conf.MaxIncomingStreams,
	}
	if conf.InitialPacketSize > 0 {
		baseQuicConf.InitialPacketSize = uint16(conf.InitialPacketSize)
	}
	// Construct a fresh congestion controller per incoming client connection
	// via GetConfigForClient. Sharing one stateful sender across concurrent
	// QUIC connections races on its unsynchronized RingBuffer and
	// packetNumberIndexedQueue (and diverging packet numbers trigger gap-fills).
	quicConf := baseQuicConf.Clone()
	quicConf.GetConfigForClient = func(info *quic.ClientHelloInfo) (*quic.Config, error) {
		cfg := baseQuicConf.Clone()
		var remoteAddr net.Addr
		if info != nil {
			remoteAddr = info.RemoteAddr
		}
		cfg.InitialCongestionControl = initialCC(conf.CongestionControl, conf.Bandwidth, remoteAddr)
		return cfg, nil
	}
	var users []hashedUser
	if len(conf.Users) > 0 {
		users = make([]hashedUser, 0, len(conf.Users))
		for u, p := range conf.Users {
			users = append(users, hashedUser{
				userHash: sha256.Sum256([]byte(u)),
				passHash: sha256.Sum256([]byte(p)),
			})
		}
	}
	s := &Server{conf: conf, users: users, log: conf.Logger}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.h3 = &http3.Server{
		Handler:    s,
		QUICConfig: quicConf,
		// EnableDatagrams is what the client's CONNECT-UDP datagrams ride
		// on; without it ReceiveDatagram/SendDatagram fail.
		EnableDatagrams: true,
		TLSConfig: &utls.Config{
			Certificates: []utls.Certificate{conf.Certificate},
		},
		ConnContext: conf.ConnContext,
	}
	s.h12 = s.newTCPHTTPServer(conf)
	return s, nil
}

// Serve accepts QUIC connections on pc until Close is called.
func (s *Server) Serve(pc net.PacketConn) error { return s.h3.Serve(pc) }

// Close shuts the server down and unblocks every relay handler.
func (s *Server) Close() error {
	s.cancel()
	return errors.Join(s.h3.Close(), s.h12.Close())
}

// ServeHTTP dispatches one request stream: plain CONNECT relays TCP,
// extended CONNECT (HTTP/3, HTTP/2) and HTTP/1.1 Upgrade: connect-udp relay
// UDP.
//
// The request stream is hijacked only after every check has passed and the
// success status is committed: http3's HTTPStream() flushes, which commits a
// default 200 OK when no status was written yet, and a later WriteHeader is
// then a no-op - validating after hijacking would silently turn rejections
// into successful CONNECTs.
func extendedConnectProtocol(r *http.Request) string {
	if p := r.Header.Get(":protocol"); p != "" {
		return p
	}
	// quic-go http3 sets r.Proto to the :protocol pseudo-header on
	// extended CONNECT requests instead of "HTTP/3.0".
	if r.Proto != "" && !strings.HasPrefix(r.Proto, "HTTP/") {
		return r.Proto
	}
	return ""
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	isH1UpgradeUDP := r.Method == http.MethodGet && r.ProtoMajor == 1 && r.ProtoMinor == 1 && isUpgradeConnectUDP(r)
	isConnect := r.Method == http.MethodConnect
	if !isConnect && !isH1UpgradeUDP {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !s.authenticate(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="masque"`)
		w.WriteHeader(http.StatusProxyAuthRequired)
		s.log.Warn("proxy auth rejected", "remote", r.RemoteAddr)
		return
	}
	if isH1UpgradeUDP {
		s.serveUDP(w, r, true)
		return
	}
	if proto := extendedConnectProtocol(r); proto != "" {
		if proto != connectUDPProtocol {
			w.WriteHeader(http.StatusNotImplemented)
			return
		}
		s.serveUDP(w, r, false)
		return
	}
	s.serveTCP(w, r)
}

const maxProxyAuthHeaderLen = 8192

func (s *Server) authenticate(r *http.Request) bool {
	if len(s.users) == 0 && s.conf.Auth == nil {
		return true
	}
	vals := r.Header.Values("Proxy-Authorization")
	if len(vals) != 1 {
		return false
	}
	user, pass, ok := parseProxyBasicAuth(vals[0])
	if !ok {
		return false
	}
	if len(s.users) > 0 {
		uh := sha256.Sum256([]byte(user))
		ph := sha256.Sum256([]byte(pass))
		var matched int
		for i := range s.users {
			uEq := subtle.ConstantTimeCompare(uh[:], s.users[i].userHash[:])
			pEq := subtle.ConstantTimeCompare(ph[:], s.users[i].passHash[:])
			matched |= uEq & pEq
		}
		if matched == 1 {
			return true
		}
	}
	if s.conf.Auth != nil {
		return s.conf.Auth(user, pass)
	}
	return false
}

func parseProxyBasicAuth(header string) (user, pass string, ok bool) {
	h := strings.TrimSpace(header)
	if len(h) == 0 || len(h) > maxProxyAuthHeaderLen {
		return "", "", false
	}
	sp := strings.IndexAny(h, " \t")
	if sp <= 0 || !strings.EqualFold(h[:sp], "Basic") {
		return "", "", false
	}
	token := strings.TrimSpace(h[sp+1:])
	if token == "" {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		return "", "", false
	}
	return strings.Cut(string(raw), ":")
}

// hijackStream commits a 200 response and takes over the raw stream. Call it
// only once the request is known to be servable.
func hijackStream(w http.ResponseWriter) (http3.Stream, bool) {
	hijacker, ok := w.(http3.HTTPStreamer)
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return nil, false
	}
	w.WriteHeader(http.StatusOK)
	str, ok := hijacker.HTTPStream().(http3.Stream)
	if !ok {
		return nil, false
	}
	return str, true
}

// serveTCP relays a plain CONNECT as a raw TCP tunnel.
func (s *Server) serveTCP(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor == 1 && (r.URL.Path != "" || r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	target, err := parseTarget("tcp", r.Host, s.conf.AllowTarget)
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		s.log.Warn("tcp target rejected", "target", r.Host, "err", err)
		return
	}
	dialCtx, dialCancel := context.WithTimeout(r.Context(), dialTimeout)
	stopDialServer := context.AfterFunc(s.ctx, dialCancel)
	up, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", target)
	stopDialServer()
	dialCancel()
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		s.log.Warn("tcp dial failed", "target", target, "err", err)
		return
	}
	defer up.Close()

	if _, isH3 := w.(http3.HTTPStreamer); isH3 {
		s.serveTCPH3(w, up)
		return
	}
	if r.ProtoMajor == 1 {
		s.serveTCPH1(w, up)
		return
	}
	if r.ProtoMajor == 2 {
		s.serveTCPH2(w, r, up)
		return
	}
	w.WriteHeader(http.StatusInternalServerError)
}

func (s *Server) serveTCPH3(w http.ResponseWriter, up net.Conn) {
	str, ok := hijackStream(w)
	if !ok {
		return
	}

	stopClose := context.AfterFunc(s.ctx, func() {
		_ = up.Close()
		str.CancelRead(0)
		str.CancelWrite(0)
	})
	defer stopClose()

	// Client half-close (a FIN on the stream) must become a TCP FIN, and a
	// TCP FIN must finish the stream - otherwise either side lingers until
	// the idle timeout. A client *reset* (a full close, not a half-close)
	// must tear the relay down at once: the target may never close its side,
	// and a relay that lingers keeps the stream's slot in
	// MaxIncomingStreams occupied until the QUIC connection dies.
	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		_, cerr := copyPooled(up, str)
		if tc, isTCP := up.(*net.TCPConn); isTCP {
			_ = tc.CloseWrite()
		}
		if cerr != nil && !errors.Is(cerr, io.EOF) {
			// The client aborted the stream (RESET_STREAM) rather than
			// half-closing it: tear the relay down at once. Waiting for the
			// target would keep the stream — and its slot in
			// MaxIncomingStreams — alive for as long as the target likes.
			_ = up.Close()
		}
	}()
	_, uerr := copyPooled(str, up)
	// The upstream finished (or died): send the client a FIN.
	_ = str.Close()
	if uerr == nil {
		// Preserve reverse TCP half-close: the target closed its write side
		// cleanly, but the client may still be transmitting final bytes before
		// closing its write side. Wait briefly for the client->upstream copy
		// to finish before cancelling reads to reclaim the MaxIncomingStreams
		// slot.
		drainTimeout := halfCloseDrainTimeout
		if s.conf.IdleTimeout > 0 && s.conf.IdleTimeout < drainTimeout {
			drainTimeout = s.conf.IdleTimeout
		}
		timer := time.NewTimer(drainTimeout)
		select {
		case <-upDone:
			timer.Stop()
			return
		case <-timer.C:
		case <-s.ctx.Done():
			timer.Stop()
		}
	}
	str.CancelRead(0)
	_ = up.Close()
	<-upDone
}

// serveUDP relays an extended CONNECT-UDP or HTTP/1.1 Upgrade: connect-udp
// flow to one UDP target.
func (s *Server) serveUDP(w http.ResponseWriter, r *http.Request, isH1Upgrade bool) {
	if isH1Upgrade && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	escapedPath := r.URL.EscapedPath()
	target, err := parseUDPPath(escapedPath)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		s.log.Warn("udp path rejected", "path", escapedPath, "err", err)
		return
	}
	addr, err := parseTarget("udp", target, s.conf.AllowTarget)
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		s.log.Warn("udp target rejected", "target", target, "err", err)
		return
	}
	dialCtx, dialCancel := context.WithTimeout(r.Context(), dialTimeout)
	stopDialServer := context.AfterFunc(s.ctx, dialCancel)
	up, err := (&net.Dialer{}).DialContext(dialCtx, "udp", addr)
	stopDialServer()
	dialCancel()
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		s.log.Warn("udp dial failed", "target", addr, "err", err)
		return
	}
	defer up.Close()

	if _, isH3 := w.(http3.HTTPStreamer); isH3 {
		s.serveUDPH3(w, r, up)
		return
	}
	if isH1Upgrade {
		s.serveUDPH1(w, r, up)
		return
	}
	if r.ProtoMajor == 2 {
		s.serveUDPH2(w, r, up)
		return
	}
	w.WriteHeader(http.StatusInternalServerError)
}

func inspectH3DatagramSupport(w http.ResponseWriter) (disabled bool, watch <-chan struct{}, conn http3.Connection) {
	hj, ok := w.(http3.Hijacker)
	if !ok {
		return false, nil, nil
	}
	conn = hj.Connection()
	if conn == nil {
		return false, nil, nil
	}
	select {
	case <-conn.ReceivedSettings():
		if st := conn.Settings(); st != nil && !st.EnableDatagrams {
			return true, nil, conn
		}
		return false, nil, conn
	default:
		return false, conn.ReceivedSettings(), conn
	}
}

func (s *Server) serveUDPH3(w http.ResponseWriter, r *http.Request, up net.Conn) {
	dgramDisabled, watch, h3Conn := inspectH3DatagramSupport(w)
	capsuleEnabled := capsuleProtocolEnabled(r.Header.Values("Capsule-Protocol"))
	if dgramDisabled && !capsuleEnabled {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	w.Header().Set("Capsule-Protocol", "?1")
	str, ok := hijackStream(w)
	if !ok {
		return
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stopServerCancel := context.AfterFunc(s.ctx, cancel)
	defer stopServerCancel()
	stopWake := context.AfterFunc(ctx, func() {
		_ = up.SetReadDeadline(time.Now())
	})
	defer stopWake()

	var capQ *capsuleWriteQueue
	var wg sync.WaitGroup
	// When the relay is done, finish the stream in both directions. Wait for
	// any queued Capsule batch to flush cleanly (cancelling write only if a
	// slow client stalls past capsuleCloseGrace) and wait for reader goroutines
	// so slots in MaxIncomingStreams and goroutines are always reclaimed.
	defer func() {
		cancel()
		str.CancelRead(0)
		_ = up.Close()
		if capQ != nil {
			capQ.Close(func() { str.CancelWrite(0) })
		}
		_ = str.Close()
		wg.Wait()
	}()

	// ReceiveDatagram hands out pooled buffers; return them after copying the
	// payload to the target, so the datagram path stays allocation-free.
	release := func([]byte) {}
	if r, ok := str.(interface{ ReleaseDatagram([]byte) }); ok {
		release = r.ReleaseDatagram
	}

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	var datagramsDisabled atomic.Bool
	datagramsDisabled.Store(dgramDisabled)

	enqueueCapsule := func(payload []byte) error {
		if capQ == nil {
			capQ = newCapsuleWriteQueue(str, nil, cancel)
		}
		return capQ.Enqueue(payload)
	}

	// Client -> target: HTTP datagrams carry a context id (0) prefix.
	if !dgramDisabled {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				buf, err := str.ReceiveDatagram(ctx)
				if err != nil {
					if masque.IsDatagramDisabledErr(err) {
						datagramsDisabled.Store(true)
						if !capsuleEnabled {
							cancel()
						}
						return
					}
					cancel()
					return
				}
				contextID, consumed, err := quicvarint.Parse(buf)
				if err != nil || contextID != 0 {
					// Unknown context: RFC 9298 says drop, not fail.
					release(buf)
					continue
				}
				_, werr := up.Write(buf[consumed:])
				release(buf)
				if werr != nil {
					cancel()
					return
				}
				lastActive.Store(time.Now().UnixNano())
			}
		}()
	}

	// Client -> target: RFC 9297 DATAGRAM capsules on the CONNECT-UDP stream.
	wg.Add(1)
	go func() {
		defer wg.Done()
		var capScratch [8]byte
		for {
			rawBuf, payload, err := masque.ReadDatagramCapsuleScratch(str, &capScratch)
			if err != nil {
				cancel()
				return
			}
			_, werr := up.Write(payload)
			pool.PutBuffer(rawBuf)
			if werr != nil {
				cancel()
				return
			}
			lastActive.Store(time.Now().UnixNano())
		}
	}()

	// Target -> client. The socket read is woken immediately via stopWake when
	// the client stream or server shuts down, and bounded by udpPollInterval so
	// idleTimeout is enforced cleanly. Size buf to 65536 (64 KiB pool class,
	// avoiding spilling into 72 KiB): buf[1:] (65535 bytes) still holds every
	// possible UDP payload.
	buf := pool.GetBuffer(65536)
	defer pool.PutBuffer(buf)
	buf[0] = 0 // RFC 9298 context ID 0
	now := time.Now()
	deadline := now.Add(udpPollInterval)
	if err := up.SetReadDeadline(deadline); err != nil {
		return
	}
	for {
		if ctx.Err() != nil {
			return
		}
		n, err := up.Read(buf[1:])
		if n > 0 {
			now = time.Now()
			lastActive.Store(now.UnixNano())
			if watch != nil {
				select {
				case <-watch:
					watch = nil
					if st := h3Conn.Settings(); st != nil && !st.EnableDatagrams {
						datagramsDisabled.Store(true)
					}
				default:
				}
			}
			if datagramsDisabled.Load() {
				if !capsuleEnabled {
					return
				}
				if err := enqueueCapsule(buf[1 : 1+n]); err != nil {
					return
				}
			} else if watch != nil && capsuleEnabled {
				// Peer SETTINGS has not arrived yet: use Capsules rather than
				// sending an unnegotiated H3 DATAGRAM frame (RFC 9297 §2.1.1).
				if err := enqueueCapsule(buf[1 : 1+n]); err != nil {
					return
				}
			} else if err := str.SendDatagram(buf[:1+n]); err != nil {
				var tooLarge *quic.DatagramTooLargeError
				if masque.IsDatagramDisabledErr(err) {
					datagramsDisabled.Store(true)
					if !capsuleEnabled {
						return
					}
					if werr := enqueueCapsule(buf[1 : 1+n]); werr != nil {
						return
					}
				} else if errors.As(err, &tooLarge) {
					if capsuleEnabled {
						if werr := enqueueCapsule(buf[1 : 1+n]); werr != nil {
							return
						}
					}
				} else {
					return
				}
			}
			// Refresh the read deadline at most once per udpPollInterval/2
			// instead of calling SetReadDeadline on every single UDP packet.
			if deadline.Sub(now) <= udpPollInterval/2 {
				deadline = now.Add(udpPollInterval)
				if err := up.SetReadDeadline(deadline); err != nil {
					return
				}
			}
		}
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				if ctx.Err() != nil {
					return
				}
				now = time.Now()
				if now.Sub(time.Unix(0, lastActive.Load())) > s.conf.IdleTimeout {
					return
				}
				deadline = now.Add(udpPollInterval)
				if err := up.SetReadDeadline(deadline); err != nil {
					return
				}
				continue
			}
			return
		}
	}
}

// initialCC builds the send-direction congestion controller: Brutal with an
// explicit rate, or the named fair-share controller ("bbrv3"/"bbr").
func initialCC(name string, bandwidth uint64, remoteAddr net.Addr) quiccongestion.CongestionControl {
	if name == "brutal" && bandwidth > 0 {
		return congestion.NewBrutalSenderWithBandwidth(bandwidth)
	}
	return congestion.NewInitialSender(name, remoteAddr)
}

// capsuleProtocolEnabled delegates to masque.CapsuleProtocolEnabled.
func capsuleProtocolEnabled(vals []string) bool {
	return masque.CapsuleProtocolEnabled(vals)
}

// udpPollInterval bounds how long a relay's socket read can delay shutdown.
const udpPollInterval = 250 * time.Millisecond

// parseTarget validates and normalizes a proxy target against the gate.
func parseTarget(network, addr string, allow func(string, netip.AddrPort) error) (string, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("target needs host:port: %w", err)
	}
	if host == "" {
		return "", errors.New("empty target host")
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return "", fmt.Errorf("invalid port %q", portStr)
	}
	ap := netip.AddrPort{}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return "", errors.New("IPv6 zone not allowed")
		}
		ap = netip.AddrPortFrom(ip.Unmap(), uint16(port))
	}
	if allow != nil {
		if err := allow(network, ap); err != nil {
			return "", err
		}
	}
	return net.JoinHostPort(host, portStr), nil
}

// parseUDPPath decodes the RFC 9298 CONNECT-UDP path from EscapedPath:
// /.well-known/masque/udp/{percent-escaped host}/{port}/. Parsing the escaped
// path guarantees percent-encoded slashes cannot confuse segment splitting.
func parseUDPPath(escapedPath string) (string, error) {
	rest, ok := strings.CutPrefix(escapedPath, udpPathPrefix)
	if !ok {
		return "", errors.New("malformed CONNECT-UDP path")
	}
	rest = strings.TrimSuffix(rest, "/")
	hostEscaped, portStr, ok := strings.Cut(rest, "/")
	if !ok || hostEscaped == "" || portStr == "" || strings.Contains(portStr, "/") {
		return "", errors.New("malformed CONNECT-UDP path")
	}
	host, err := url.PathUnescape(hostEscaped)
	if err != nil {
		return "", fmt.Errorf("unescape host: %w", err)
	}
	if host == "" || strings.ContainsAny(host, "/\\[] \t\r\n%@#?") {
		return "", errors.New("invalid CONNECT-UDP host")
	}
	for i := 0; i < len(host); i++ {
		if host[i] < 0x20 || host[i] >= 0x7f {
			return "", errors.New("invalid CONNECT-UDP host")
		}
	}
	if strings.Contains(host, ":") {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is6() || ip.Zone() != "" {
			return "", errors.New("invalid CONNECT-UDP host")
		}
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return "", fmt.Errorf("invalid port %q", portStr)
	}
	return net.JoinHostPort(host, portStr), nil
}

type onlyWriter struct{ io.Writer }
type onlyReader struct{ io.Reader }

// copyPooled copies src to dst using a pooled 32 KiB buffer. Hiding
// io.ReaderFrom/io.WriterTo prevents (*net.TCPConn).ReadFrom/WriteTo from
// falling back to net.genericReadFrom/genericWriteTo, which would ignore the
// pooled buffer and allocate a fresh 32 KiB heap slice on every relay.
func copyPooled(dst io.Writer, src io.Reader) (int64, error) {
	buf := pool.GetBuffer(32 << 10)
	defer pool.PutBuffer(buf)
	return io.CopyBuffer(onlyWriter{dst}, onlyReader{src}, buf)
}
