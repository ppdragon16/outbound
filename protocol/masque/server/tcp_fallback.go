package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/masque"
	utls "github.com/refraction-networking/utls"
)

func toStdTLSCert(c utls.Certificate) tls.Certificate {
	return tls.Certificate{
		Certificate:                 c.Certificate,
		PrivateKey:                  c.PrivateKey,
		OCSPStaple:                  c.OCSPStaple,
		SignedCertificateTimestamps: c.SignedCertificateTimestamps,
		Leaf:                        c.Leaf,
	}
}

// newTCPHTTPServer builds the TLS HTTP/2 + HTTP/1.1 fallback server using
// stdlib crypto/tls (TLS 1.2/1.3 AEAD suites compatible with kTLS and HTTP/2).
//
// Note: HTTP/2 plain CONNECT, HTTP/1.1 CONNECT, and HTTP/1.1 Upgrade:
// connect-udp (RFC 9298 section 3.3) work out of the box. HTTP/2 extended
// CONNECT-UDP (RFC 9298 section 3.4 / RFC 8441) on Go's net/http HTTP/2 stack
// requires GODEBUG=http2xconnect=1 so SETTINGS_ENABLE_CONNECT_PROTOCOL is
// advertised to peers.
func (s *Server) newTCPHTTPServer(conf Config) *http.Server {
	tlsConf := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
	}
	if len(conf.Certificate.Certificate) > 0 {
		tlsConf.Certificates = []tls.Certificate{toStdTLSCert(conf.Certificate)}
	}
	h2Conf := &http.HTTP2Config{
		MaxReadFrameSize:              256 << 10,
		MaxReceiveBufferPerConnection: 2 << 20,
		MaxReceiveBufferPerStream:     1 << 20,
	}
	if conf.MaxIncomingStreams > 0 {
		h2Conf.MaxConcurrentStreams = int(conf.MaxIncomingStreams)
	}
	return &http.Server{
		Handler:           s,
		TLSConfig:         tlsConf,
		HTTP2:             h2Conf,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       conf.IdleTimeout,
		ErrorLog:          slog.NewLogLogger(conf.Logger.Handler(), slog.LevelWarn),
		BaseContext:       func(net.Listener) context.Context { return s.ctx },
	}
}

// ServeTCP accepts TLS TCP connections (HTTP/2 and HTTP/1.1 fallback) on ln
// until Close is called.
func (s *Server) ServeTCP(ln net.Listener) error {
	if len(s.h12.TLSConfig.Certificates) == 0 {
		return errors.New("masque/server: TLS certificate required")
	}
	return s.h12.ServeTLS(ln, "", "")
}

func isUpgradeConnectUDP(r *http.Request) bool {
	return headerHasToken(r.Header.Values("Connection"), "upgrade") &&
		headerHasToken(r.Header.Values("Upgrade"), connectUDPProtocol)
}

func headerHasToken(vals []string, want string) bool {
	for _, v := range vals {
		for tok := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), want) {
				return true
			}
		}
	}
	return false
}

// bufferedReader preserves any pipelined bytes buffered by http.Server's
// bufio.Reader while bypassing bufio.Reader once those bytes are drained.
func bufferedReader(br *bufio.Reader, conn net.Conn) io.Reader {
	if br == nil {
		return conn
	}
	if n := br.Buffered(); n > 0 {
		return io.MultiReader(io.LimitReader(br, int64(n)), conn)
	}
	return conn
}

type flushWriter struct {
	w     io.Writer
	flush func() error
}

func (fw flushWriter) Write(p []byte) (int, error) {
	n, err := fw.w.Write(p)
	if err != nil {
		return n, err
	}
	if n > 0 && fw.flush != nil {
		if ferr := fw.flush(); ferr != nil {
			return n, ferr
		}
	}
	return n, nil
}

func (s *Server) serveTCPH1(w http.ResponseWriter, up net.Conn) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		s.log.Warn("http/1.1 hijack failed", "err", err)
		return
	}
	defer conn.Close()

	if _, err := iout.WriteFull(conn, []byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	clientSrc := bufferedReader(brw.Reader, conn)

	stopClose := context.AfterFunc(s.ctx, func() {
		_ = up.Close()
		_ = conn.Close()
	})
	defer stopClose()

	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		_, cerr := copyPooled(up, clientSrc)
		if tc, isTCP := up.(*net.TCPConn); isTCP {
			_ = tc.CloseWrite()
		}
		if cerr != nil && !errors.Is(cerr, io.EOF) {
			_ = up.Close()
		}
	}()

	_, uerr := copyPooled(conn, up)
	if cw, hasCW := conn.(interface{ CloseWrite() error }); hasCW {
		_ = cw.CloseWrite()
	}
	if uerr == nil {
		drainTimeout := halfCloseDrainTimeout
		if s.conf.IdleTimeout > 0 && s.conf.IdleTimeout < drainTimeout {
			drainTimeout = s.conf.IdleTimeout
		}
		timer := time.NewTimer(drainTimeout)
		select {
		case <-upDone:
			timer.Stop()
			_ = conn.Close()
			_ = up.Close()
			return
		case <-timer.C:
		case <-s.ctx.Done():
			timer.Stop()
		}
	}
	_ = conn.Close()
	_ = up.Close()
	<-upDone
}

func (s *Server) serveTCPH2(w http.ResponseWriter, r *http.Request, up net.Conn) {
	rc := http.NewResponseController(w)
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		return
	}

	stopClose := context.AfterFunc(s.ctx, func() {
		_ = up.Close()
		_ = r.Body.Close()
	})
	defer stopClose()

	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		_, cerr := copyPooled(up, r.Body)
		if tc, isTCP := up.(*net.TCPConn); isTCP {
			_ = tc.CloseWrite()
		}
		if cerr != nil && !errors.Is(cerr, io.EOF) {
			_ = up.Close()
		}
	}()

	_, _ = copyPooled(flushWriter{w: w, flush: rc.Flush}, up)
	_ = r.Body.Close()
	_ = up.Close()
	<-upDone
}

func (s *Server) serveUDPH1(w http.ResponseWriter, r *http.Request, up net.Conn) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		s.log.Warn("http/1.1 connect-udp hijack failed", "err", err)
		return
	}
	defer conn.Close()

	const resp = "HTTP/1.1 101 Switching Protocols\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: connect-udp\r\n" +
		"Capsule-Protocol: ?1\r\n\r\n"
	if _, err := iout.WriteFull(conn, []byte(resp)); err != nil {
		return
	}
	clientSrc := bufferedReader(brw.Reader, conn)
	s.serveUDPCapsuleStream(
		r.Context(),
		up,
		clientSrc,
		conn,
		nil,
		func() { _ = conn.SetReadDeadline(time.Now()) },
		func() { _ = conn.Close() },
	)
}

func (s *Server) serveUDPH2(w http.ResponseWriter, r *http.Request, up net.Conn) {
	rc := http.NewResponseController(w)
	w.Header().Set("Capsule-Protocol", "?1")
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		return
	}

	s.serveUDPCapsuleStream(
		r.Context(),
		up,
		r.Body,
		w,
		rc.Flush,
		func() { _ = r.Body.Close() },
		func() { _ = rc.SetWriteDeadline(time.Now().Add(-time.Second)) },
	)
}

// serveUDPCapsuleStream relays UDP strictly over RFC 9297 DATAGRAM Capsules
// (used by HTTP/1.1 Upgrade: connect-udp and HTTP/2 extended CONNECT-UDP).
func (s *Server) serveUDPCapsuleStream(
	reqCtx context.Context,
	up net.Conn,
	clientR io.Reader,
	clientW io.Writer,
	flush func() error,
	unblockRead func(),
	unblockWrite func(),
) {
	ctx, cancel := context.WithCancel(reqCtx)
	defer cancel()
	stopServerCancel := context.AfterFunc(s.ctx, cancel)
	defer stopServerCancel()
	stopWake := context.AfterFunc(ctx, func() {
		_ = up.SetReadDeadline(time.Now())
	})
	defer stopWake()

	capQ := newCapsuleWriteQueue(clientW, flush, cancel)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		if unblockRead != nil {
			unblockRead()
		}
		_ = up.Close()
		capQ.Close(unblockWrite)
		wg.Wait()
	}()

	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())

	wg.Add(1)
	go func() {
		defer wg.Done()
		var capScratch [8]byte
		for {
			rawBuf, payload, err := masque.ReadDatagramCapsuleScratch(clientR, &capScratch)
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

	buf := pool.GetBuffer(65536)
	defer pool.PutBuffer(buf)
	now := time.Now()
	deadline := now.Add(udpPollInterval)
	if err := up.SetReadDeadline(deadline); err != nil {
		return
	}
	for {
		if ctx.Err() != nil {
			return
		}
		n, err := up.Read(buf)
		if n > 0 {
			now = time.Now()
			lastActive.Store(now.UnixNano())
			if qerr := capQ.Enqueue(buf[:n]); qerr != nil {
				return
			}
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
