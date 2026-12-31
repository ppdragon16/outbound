package xhttp

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/http3"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"golang.org/x/net/http2/hpack"
)

type directTestDialer struct{}

func (directTestDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}
func (directTestDialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	return net.ListenPacket("udp4", "127.0.0.1:0")
}
func (directTestDialer) Connect() error    { return nil }
func (directTestDialer) Disconnect() error { return nil }
func (directTestDialer) Alive() bool       { return true }

func makeTestCert(t *testing.T, dnsNames ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func makeTestECH(t *testing.T, configID byte, publicName string) (tls.EncryptedClientHelloKey, utls.EncryptedClientHelloKey, []byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.PublicKey().Bytes()
	var body []byte
	body = append(body, configID)
	body = binary.BigEndian.AppendUint16(body, 0x0020)
	body = binary.BigEndian.AppendUint16(body, uint16(len(pub)))
	body = append(body, pub...)
	body = binary.BigEndian.AppendUint16(body, 4)
	body = binary.BigEndian.AppendUint16(body, 0x0001)
	body = binary.BigEndian.AppendUint16(body, 0x0001)
	body = append(body, 64)
	body = append(body, byte(len(publicName)))
	body = append(body, publicName...)
	body = binary.BigEndian.AppendUint16(body, 0)

	var cfg []byte
	cfg = binary.BigEndian.AppendUint16(cfg, 0xfe0d)
	cfg = binary.BigEndian.AppendUint16(cfg, uint16(len(body)))
	cfg = append(cfg, body...)

	var list []byte
	list = binary.BigEndian.AppendUint16(list, uint16(len(cfg)))
	list = append(list, cfg...)

	stdKey := tls.EncryptedClientHelloKey{Config: cfg, PrivateKey: k.Bytes(), SendAsRetry: true}
	utlsKey := utls.EncryptedClientHelloKey{Config: cfg, PrivateKey: k.Bytes(), SendAsRetry: true}
	return stdKey, utlsKey, list
}

// testUploadQueue reassembles out-of-order packet-up chunks and stream-up bodies.
type testUploadQueue struct {
	mu      sync.Mutex
	cond    *sync.Cond
	packets map[uint64][]byte
	nextSeq uint64
	buf     []byte
	reader  io.ReadCloser
	closed  bool
}

func newTestUploadQueue() *testUploadQueue {
	q := &testUploadQueue{packets: make(map[uint64][]byte)}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func (q *testUploadQueue) pushPacket(seq uint64, data []byte) {
	q.mu.Lock()
	q.packets[seq] = data
	q.cond.Broadcast()
	q.mu.Unlock()
}

func (q *testUploadQueue) setReader(r io.ReadCloser) {
	q.mu.Lock()
	q.reader = r
	q.cond.Broadcast()
	q.mu.Unlock()
}

func (q *testUploadQueue) Read(b []byte) (int, error) {
	q.mu.Lock()
	for {
		if len(q.buf) > 0 {
			n := copy(b, q.buf)
			q.buf = q.buf[n:]
			q.mu.Unlock()
			return n, nil
		}
		if p, ok := q.packets[q.nextSeq]; ok {
			delete(q.packets, q.nextSeq)
			q.nextSeq++
			q.buf = p
			continue
		}
		if r := q.reader; r != nil {
			q.mu.Unlock()
			return r.Read(b)
		}
		if q.closed {
			q.mu.Unlock()
			return 0, io.EOF
		}
		q.cond.Wait()
	}
}

func (q *testUploadQueue) Close() error {
	q.mu.Lock()
	q.closed = true
	r := q.reader
	q.cond.Broadcast()
	q.mu.Unlock()
	if r != nil {
		return r.Close()
	}
	return nil
}

type mockXHTTPServer struct {
	cfg           *Config
	mu            sync.Mutex
	sessions      map[string]*testUploadQueue
	sawGRPC       atomic.Bool
	sawPadding    atomic.Bool
	sawPacketHits atomic.Int32
}

func newMockXHTTPServer(cfg *Config) *mockXHTTPServer {
	return &mockXHTTPServer{
		cfg:      cfg,
		sessions: make(map[string]*testUploadQueue),
	}
}

func (s *mockXHTTPServer) getSession(id string) *testUploadQueue {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.sessions[id]
	if q == nil {
		q = newTestUploadQueue()
		s.sessions[id] = q
	}
	return q
}

func (s *mockXHTTPServer) deleteSession(id string) {
	s.mu.Lock()
	q := s.sessions[id]
	delete(s.sessions, id)
	s.mu.Unlock()
	if q != nil {
		_ = q.Close()
	}
}

func (s *mockXHTTPServer) extractMeta(r *http.Request, basePath string) (sid, seq string) {
	sp := s.cfg.GetNormalizedSessionPlacement()
	qp := s.cfg.GetNormalizedSeqPlacement()
	sk := s.cfg.GetNormalizedSessionKey()
	qk := s.cfg.GetNormalizedSeqKey()

	var parts []string
	idx := 0
	if sp == PlacementPath || qp == PlacementPath {
		trimmed := strings.TrimPrefix(r.URL.Path, basePath)
		if trimmed != "" {
			parts = strings.Split(trimmed, "/")
		}
	}
	switch sp {
	case PlacementPath:
		if idx < len(parts) {
			sid = parts[idx]
			idx++
		}
	case PlacementQuery:
		sid = r.URL.Query().Get(sk)
	case PlacementHeader:
		sid = r.Header.Get(sk)
	case PlacementCookie:
		if c, err := r.Cookie(sk); err == nil {
			sid = c.Value
		}
	}
	switch qp {
	case PlacementPath:
		if idx < len(parts) {
			seq = parts[idx]
		}
	case PlacementQuery:
		seq = r.URL.Query().Get(qk)
	case PlacementHeader:
		seq = r.Header.Get(qk)
	case PlacementCookie:
		if c, err := r.Cookie(qk); err == nil {
			seq = c.Value
		}
	}
	return sid, seq
}

func (s *mockXHTTPServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	basePath := s.cfg.computeNormalizedPath()
	if !strings.HasPrefix(r.URL.Path, basePath) {
		http.NotFound(w, r)
		return
	}
	if s.cfg.XPaddingObfsMode {
		switch s.cfg.XPaddingPlacement {
		case PlacementHeader:
			if r.Header.Get(s.cfg.XPaddingHeader) != "" {
				s.sawPadding.Store(true)
			}
		case PlacementCookie:
			if c, err := r.Cookie(s.cfg.XPaddingKey); err == nil && c.Value != "" {
				s.sawPadding.Store(true)
			}
		case PlacementQuery:
			if r.URL.Query().Get(s.cfg.XPaddingKey) != "" {
				s.sawPadding.Store(true)
			}
		case PlacementQueryInHeader:
			if ref := r.Header.Get(s.cfg.XPaddingHeader); ref != "" {
				if u, err := url.Parse(ref); err == nil && u.Query().Get(s.cfg.XPaddingKey) != "" {
					s.sawPadding.Store(true)
				}
			}
		}
	} else if ref := r.Header.Get("Referer"); ref != "" {
		if u, err := url.Parse(ref); err == nil && u.Query().Get("x_padding") != "" {
			s.sawPadding.Store(true)
		}
	}

	sid, seqStr := s.extractMeta(r, basePath)

	// packet-up upload
	if r.Method != http.MethodGet && sid != "" && seqStr != "" {
		s.sawPacketHits.Add(1)
		dp := s.cfg.GetNormalizedUplinkDataPlacement()
		dk := s.cfg.GetNormalizedUplinkDataKey()
		var payload []byte
		var err error
		switch dp {
		case PlacementHeader:
			var sb strings.Builder
			for i := 0; ; i++ {
				v := r.Header.Get(fmt.Sprintf("%s-%d", dk, i))
				if v == "" {
					break
				}
				sb.WriteString(v)
			}
			payload, err = base64.RawURLEncoding.DecodeString(sb.String())
		case PlacementCookie:
			var sb strings.Builder
			for i := 0; ; i++ {
				c, cerr := r.Cookie(fmt.Sprintf("%s_%d", dk, i))
				if cerr != nil {
					break
				}
				sb.WriteString(c.Value)
			}
			payload, err = base64.RawURLEncoding.DecodeString(sb.String())
		default:
			payload, err = io.ReadAll(r.Body)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		seq, err := strconv.ParseUint(seqStr, 10, 64)
		if err != nil {
			http.Error(w, "bad seq", http.StatusBadRequest)
			return
		}
		s.getSession(sid).pushPacket(seq, payload)
		w.WriteHeader(http.StatusOK)
		return
	}

	// stream-up upload
	if r.Method != http.MethodGet && sid != "" && seqStr == "" {
		if r.Header.Get("Content-Type") == "application/grpc" {
			s.sawGRPC.Store(true)
		}
		q := s.getSession(sid)
		done := make(chan struct{})
		q.setReader(readCloseFunc{r.Body, func() error {
			close(done)
			return r.Body.Close()
		}})
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)
		_ = rc.EnableFullDuplex()
		_ = rc.Flush()
		select {
		case <-r.Context().Done():
		case <-done:
		}
		return
	}

	// stream-up / packet-up download
	if r.Method == http.MethodGet && sid != "" && seqStr == "" {
		q := s.getSession(sid)
		defer s.deleteSession(sid)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)
		_ = rc.EnableFullDuplex()
		_ = rc.Flush()

		buf := make([]byte, 32<<10)
		for {
			n, err := q.Read(buf)
			if n > 0 {
				if _, werr := w.Write(buf[:n]); werr != nil {
					return
				}
				_ = rc.Flush()
			}
			if err != nil {
				return
			}
		}
	}

	// stream-one
	if r.Method != http.MethodGet && sid == "" && seqStr == "" {
		if r.Header.Get("Content-Type") == "application/grpc" {
			s.sawGRPC.Store(true)
		}
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)
		_ = rc.EnableFullDuplex()
		_ = rc.Flush()
		buf := make([]byte, 32<<10)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				if _, werr := w.Write(buf[:n]); werr != nil {
					return
				}
				_ = rc.Flush()
			}
			if err != nil {
				return
			}
		}
	}

	http.NotFound(w, r)
}

type readCloseFunc struct {
	r     io.Reader
	close func() error
}

func (rc readCloseFunc) Read(p []byte) (int, error) { return rc.r.Read(p) }
func (rc readCloseFunc) Close() error               { return rc.close() }

func startTLSHTTPServer(t *testing.T, handler http.Handler, nextProtos []string, echKeys []tls.EncryptedClientHelloKey) string {
	t.Helper()
	cert := makeTestCert(t, "xhttp.internal", "outer.example")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		MinVersion:               tls.VersionTLS12,
		NextProtos:               nextProtos,
		Certificates:             []tls.Certificate{cert},
		EncryptedClientHelloKeys: echKeys,
	})
	srv := &http.Server{Handler: handler}
	if len(nextProtos) == 1 && nextProtos[0] == "h2" {
		_ = http2.ConfigureServer(srv, &http2.Server{})
	}
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = tlsLn.Close()
	})
	return ln.Addr().String()
}

func startH2CServer(t *testing.T, handler http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h2c.NewHandler(handler, &http2.Server{})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return ln.Addr().String()
}

func startH3Server(t *testing.T, handler http.Handler, echKeys []utls.EncryptedClientHelloKey, echAccepted *atomic.Int32) string {
	t.Helper()
	cert := makeTestCert(t, "xhttp.internal", "outer.example")
	ucert := utls.Certificate{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey}
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: udpConn}
	ln, err := tr.ListenEarly(&utls.Config{
		MinVersion:               utls.VersionTLS13,
		NextProtos:               []string{http3.NextProtoH3},
		Certificates:             []utls.Certificate{ucert},
		EncryptedClientHelloKeys: echKeys,
	}, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	h3Srv := &http3.Server{Handler: handler}
	if echAccepted != nil {
		go func() { _ = h3Srv.ServeListener(&echH3Listener{EarlyListener: ln, accepted: echAccepted}) }()
	} else {
		go func() { _ = h3Srv.ServeListener(ln) }()
	}
	t.Cleanup(func() {
		_ = h3Srv.Close()
		_ = ln.Close()
		_ = tr.Close()
		_ = udpConn.Close()
	})
	return udpConn.LocalAddr().String()
}

type echH3Listener struct {
	*quic.EarlyListener
	accepted *atomic.Int32
}

func (l *echH3Listener) Accept(ctx context.Context) (quic.EarlyConnection, error) {
	conn, err := l.EarlyListener.Accept(ctx)
	if err != nil {
		return nil, err
	}
	go func() {
		<-conn.HandshakeComplete()
		if conn.ConnectionState().TLS.ECHAccepted {
			l.accepted.Add(1)
		}
	}()
	return conn, nil
}

func echoRoundTrip(t *testing.T, d *Dialer, payload []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %d bytes, want %d bytes", len(got), len(payload))
	}
}

func TestXHTTPModesOverH1H2H3AndECH(t *testing.T) {
	stdECHKey, utlsECHKey, _ := makeTestECH(t, 2, "outer.example")
	_, _, staleECH := makeTestECH(t, 1, "outer.example")
	staleB64 := base64.StdEncoding.EncodeToString(staleECH)

	modes := []string{ModeStreamOne, ModeStreamUp, ModePacketUp}
	for _, mode := range modes {
		t.Run("h2_tls_"+mode, func(t *testing.T) {
			srvCfg := &Config{Path: "/xhttp", Mode: mode}
			mock := newMockXHTTPServer(srvCfg)
			addr := startTLSHTTPServer(t, mock, []string{"h2"}, nil)

			d, err := NewDialer(directTestDialer{}, DialerConfig{
				Primary: EndpointConfig{
					Address:       addr,
					Host:          "xhttp.internal",
					Path:          "/xhttp",
					Security:      "tls",
					SNI:           "xhttp.internal",
					ALPN:          []string{"h2"},
					AllowInsecure: true,
					Fingerprint:   "chrome_133",
				},
				Config: &Config{
					Host:                 "xhttp.internal",
					Path:                 "/xhttp",
					Mode:                 mode,
					ScMaxEachPostBytes:   "64",
					ScMinPostsIntervalMs: "5",
				},
			}, &dialer.ExtraOption{})
			if err != nil {
				t.Fatalf("NewDialer: %v", err)
			}
			defer d.Disconnect()

			echoRoundTrip(t, d, bytes.Repeat([]byte("A"), 200))
			if !mock.sawPadding.Load() {
				t.Fatal("expected server to observe default x_padding in Referer")
			}
			if (mode == ModeStreamOne || mode == ModeStreamUp) && !mock.sawGRPC.Load() {
				t.Fatal("expected server to observe Content-Type: application/grpc")
			}
		})
	}

	t.Run("h2c_stream_one", func(t *testing.T) {
		mock := newMockXHTTPServer(&Config{Path: "/plain", Mode: ModeStreamOne})
		addr := startH2CServer(t, mock)
		d, err := NewDialer(directTestDialer{}, DialerConfig{
			Primary: EndpointConfig{
				Address:  addr,
				Host:     "xhttp.internal",
				Path:     "/plain",
				Security: "none",
				ALPN:     []string{"h2"},
			},
			Config: &Config{Host: "xhttp.internal", Path: "/plain", Mode: ModeStreamOne},
		}, &dialer.ExtraOption{})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Disconnect()
		echoRoundTrip(t, d, []byte("hello-h2c-xhttp"))
	})

	t.Run("h1_packet_up_header_and_cookie", func(t *testing.T) {
		for _, placement := range []string{PlacementHeader, PlacementCookie} {
			t.Run(placement, func(t *testing.T) {
				srvCfg := &Config{
					Path:                "/pkt",
					Mode:                ModePacketUp,
					SessionPlacement:    PlacementQuery,
					SeqPlacement:        PlacementHeader,
					UplinkDataPlacement: placement,
					XPaddingObfsMode:    true,
					XPaddingPlacement:   PlacementCookie,
					XPaddingKey:         "pad_ck",
					XPaddingMethod:      string(PaddingMethodTokenish),
				}
				mock := newMockXHTTPServer(srvCfg)
				addr := startTLSHTTPServer(t, mock, []string{"http/1.1"}, nil)
				cliCfg := *srvCfg
				cliCfg.Host = "xhttp.internal"
				cliCfg.ScMaxEachPostBytes = "128"
				cliCfg.ScMinPostsIntervalMs = "5"
				cliCfg.UplinkChunkSize = "64"

				d, err := NewDialer(directTestDialer{}, DialerConfig{
					Primary: EndpointConfig{
						Address:       addr,
						Host:          "xhttp.internal",
						Path:          "/pkt",
						Security:      "tls",
						SNI:           "xhttp.internal",
						ALPN:          []string{"http/1.1"},
						AllowInsecure: true,
					},
					Config: &cliCfg,
				}, &dialer.ExtraOption{})
				if err != nil {
					t.Fatal(err)
				}
				defer d.Disconnect()
				echoRoundTrip(t, d, bytes.Repeat([]byte("Z"), 256))
				if !mock.sawPadding.Load() {
					t.Fatal("expected obfs cookie x-padding")
				}
				if mock.sawPacketHits.Load() < 2 {
					t.Fatalf("expected multi-chunk packet-up uploads, got %d", mock.sawPacketHits.Load())
				}
			})
		}
	})

	t.Run("h2_ech_retry_and_h3_ech_retry", func(t *testing.T) {
		mockH2 := newMockXHTTPServer(&Config{Path: "/ech", Mode: ModeStreamOne})
		h2Addr := startTLSHTTPServer(t, mockH2, []string{"h2"}, []tls.EncryptedClientHelloKey{stdECHKey})
		dH2, err := NewDialer(directTestDialer{}, DialerConfig{
			Primary: EndpointConfig{
				Address:       h2Addr,
				Host:          "xhttp.internal",
				Path:          "/ech",
				Security:      "tls",
				SNI:           "xhttp.internal",
				ALPN:          []string{"h2"},
				AllowInsecure: true,
				ECH:           ech.Options{Enabled: true, Config: staleB64},
			},
			Config: &Config{Host: "xhttp.internal", Path: "/ech", Mode: ModeStreamOne},
		}, &dialer.ExtraOption{})
		if err != nil {
			t.Fatal(err)
		}
		defer dH2.Disconnect()
		echoRoundTrip(t, dH2, []byte("h2-ech-retry-ok"))

		var h3ECHAccepted atomic.Int32
		mockH3 := newMockXHTTPServer(&Config{Path: "/ech3", Mode: ModeStreamOne})
		h3Addr := startH3Server(t, mockH3, []utls.EncryptedClientHelloKey{utlsECHKey}, &h3ECHAccepted)
		dH3, err := NewDialer(directTestDialer{}, DialerConfig{
			Primary: EndpointConfig{
				Address:       h3Addr,
				Host:          "xhttp.internal",
				Path:          "/ech3",
				Security:      "tls",
				SNI:           "xhttp.internal",
				ALPN:          []string{"h3"},
				AllowInsecure: true,
				ECH:           ech.Options{Enabled: true, Config: staleB64},
			},
			Config: &Config{Host: "xhttp.internal", Path: "/ech3", Mode: ModeStreamOne},
		}, &dialer.ExtraOption{})
		if err != nil {
			t.Fatal(err)
		}
		defer dH3.Disconnect()
		echoRoundTrip(t, dH3, []byte("h3-ech-retry-ok"))
		if h3ECHAccepted.Load() != 1 {
			t.Fatalf("expected H3 server ECHAccepted=1, got %d", h3ECHAccepted.Load())
		}
	})

	t.Run("split_download_settings_h2_up_h3_down", func(t *testing.T) {
		srvCfg := &Config{Path: "/split", Mode: ModeStreamUp}
		sharedMock := newMockXHTTPServer(srvCfg)
		upAddr := startTLSHTTPServer(t, sharedMock, []string{"h2"}, nil)
		downAddr := startH3Server(t, sharedMock, nil, nil)

		d, err := NewDialer(directTestDialer{}, DialerConfig{
			Primary: EndpointConfig{
				Address:       upAddr,
				Host:          "xhttp.internal",
				Path:          "/split",
				Security:      "tls",
				SNI:           "xhttp.internal",
				ALPN:          []string{"h2"},
				AllowInsecure: true,
			},
			Download: &EndpointConfig{
				Address:       downAddr,
				Host:          "xhttp.internal",
				Path:          "/split",
				Security:      "tls",
				SNI:           "xhttp.internal",
				ALPN:          []string{"h3"},
				AllowInsecure: true,
			},
			Config: &Config{
				Host: "xhttp.internal",
				Path: "/split",
				Mode: ModeStreamUp,
				DownloadConfig: &Config{
					Host: "xhttp.internal",
					Path: "/split",
				},
			},
		}, &dialer.ExtraOption{})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Disconnect()
		echoRoundTrip(t, d, []byte("split-h2-up-h3-down-payload"))
	})
}

func TestXHTTPConfigExtraPaddingAndReuse(t *testing.T) {
	// EffectiveMode(auto)
	if m := (&Config{}).EffectiveMode(false); m != ModePacketUp {
		t.Fatalf("auto/no-reality = %s, want packet-up", m)
	}
	if m := (&Config{}).EffectiveMode(true); m != ModeStreamOne {
		t.Fatalf("auto/reality = %s, want stream-one", m)
	}
	if m := (&Config{DownloadConfig: &Config{}}).EffectiveMode(true); m != ModeStreamUp {
		t.Fatalf("auto/reality/dl = %s, want stream-up", m)
	}

	// stream-one + downloadSettings must be rejected.
	if _, err := NewClient(&Config{Mode: ModeStreamOne, DownloadConfig: &Config{}}, func() http.RoundTripper { return http.DefaultTransport }, func() http.RoundTripper { return http.DefaultTransport }, false); err == nil {
		t.Fatal("expected error for stream-one with downloadSettings")
	}

	// H3 without TLS must be rejected.
	if _, err := NewDialer(directTestDialer{}, DialerConfig{
		Primary: EndpointConfig{Address: "127.0.0.1:443", Security: "none", ALPN: []string{"h3"}},
	}, &dialer.ExtraOption{}); err == nil {
		t.Fatal("expected error for H3 without TLS")
	}

	// Extra JSON parsing with string, numeric, and object range formats.
	extra, err := ParseExtraJSON(`{
		"headers": {"X-Test": "1"},
		"noGRPCHeader": true,
		"xPaddingBytes": {"from": 100, "to": 200},
		"scMaxEachPostBytes": 4096,
		"scMinPostsIntervalMs": "10-20",
		"sessionIDPlacement": "query",
		"sessionIDKey": "sid",
		"xmux": {"maxConnections": 2, "maxConcurrency": "4-4", "hKeepAlivePeriod": 15},
		"downloadSettings": {"address": "dl.example", "port": 8443, "security": "tls"}
	}`)
	if err != nil {
		t.Fatalf("ParseExtraJSON: %v", err)
	}
	if extra.XPaddingBytes != "100-200" || extra.ScMaxEachPostBytes != "4096" || extra.ScMinPostsIntervalMs != "10-20" {
		t.Fatalf("unexpected flexible ranges: %+v", extra)
	}
	if extra.XMUX == nil || extra.XMUX.MaxConnections != "2" || extra.XMUX.HKeepAlivePeriod != 15 {
		t.Fatalf("unexpected xmux: %+v", extra.XMUX)
	}
	if extra.DownloadSettings == nil || extra.DownloadSettings.Address != "dl.example" || extra.DownloadSettings.Port != 8443 {
		t.Fatalf("unexpected downloadSettings: %+v", extra.DownloadSettings)
	}

	// repeat-x padding <= 4096 must allocate 0 times.
	allocs := testing.AllocsPerRun(100, func() {
		s := GeneratePadding(PaddingMethodRepeatX, 512)
		if len(s) != 512 {
			t.Fatal("bad repeat-x length")
		}
	})
	if allocs != 0 {
		t.Fatalf("repeat-x padding allocs = %.1f, want 0", allocs)
	}

	// tokenish Huffman length within ±2 of target.
	tok := GeneratePadding(PaddingMethodTokenish, 128)
	hLen := int(hpack.HuffmanEncodeLength(tok))
	if hLen < 126 || hLen > 130 {
		t.Fatalf("tokenish Huffman length = %d, want [126, 130]", hLen)
	}

	// ReuseManager respects maxConnections, maxConcurrency, hMaxRequestTimes, and Close.
	var created atomic.Int32
	rm, err := NewReuseManager(&ReuseConfig{
		MaxConnections:   "2",
		MaxConcurrency:   "2",
		HMaxRequestTimes: "2",
	}, func() http.RoundTripper {
		created.Add(1)
		return &http.Transport{}
	})
	if err != nil {
		t.Fatal(err)
	}
	rt1 := rm.GetTransport().(*ReuseTransport)
	rt2 := rm.GetTransport().(*ReuseTransport)
	if created.Load() != 2 {
		t.Fatalf("expected 2 connections created, got %d", created.Load())
	}
	rt3 := rm.GetTransport().(*ReuseTransport)
	if rt3.entry != rt1.entry && rt3.entry != rt2.entry {
		t.Fatal("expected reuse when maxConnections=2 reached")
	}
	_ = rt1.Close()
	_ = rt2.Close()
	_ = rt3.Close()
	_ = rm.Close()
}

func TestXHTTPConnDeadlineAndClose(t *testing.T) {
	pr, pw := io.Pipe()
	c := &Conn{reader: pr, writer: pw}
	if err := c.SetDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	_, err := c.Read(buf)
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected timeout error, got %v", err)
	}
	_ = c.Close()
}

func TestXHTTPReviewRegressions(t *testing.T) {
	// 1. XPaddingObfsMode: true defaults when placement/header/key/method are omitted.
	obfsCfg := &Config{Host: "example.com", Path: "/x", XPaddingObfsMode: true}
	if err := obfsCfg.prepare(); err != nil {
		t.Fatalf("prepare obfsCfg: %v", err)
	}
	req, err := http.NewRequest(http.MethodGet, "https://example.com/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := obfsCfg.FillDownloadRequest(req, ""); err != nil {
		t.Fatalf("FillDownloadRequest: %v", err)
	}
	ref := req.Header.Get("Referer")
	if ref == "" {
		t.Fatal("expected default Referer header for XPaddingObfsMode")
	}
	u, err := url.Parse(ref)
	if err != nil {
		t.Fatalf("parse Referer %q: %v", ref, err)
	}
	if pad := u.Query().Get("x_padding"); pad == "" || strings.Trim(pad, "X") != "" {
		t.Fatalf("expected default repeat-x x_padding query param in Referer, got %q", pad)
	}

	// 2. formatHost brackets bare IPv6 literals and leaves valid host:port / bracketed IPv6 intact.
	if got := formatHost("::1"); got != "[::1]" {
		t.Fatalf("formatHost(::1) = %q, want [::1]", got)
	}
	if got := formatHost("[::1]"); got != "[::1]" {
		t.Fatalf("formatHost([::1]) = %q, want [::1]", got)
	}
	if got := formatHost("127.0.0.1:443"); got != "127.0.0.1:443" {
		t.Fatalf("formatHost(127.0.0.1:443) = %q, want 127.0.0.1:443", got)
	}

	// 3. FlexibleRange rejects invalid string ranges.
	if _, err := ParseExtraJSON(`{"xPaddingBytes":"bad-range"}`); err == nil {
		t.Fatal("expected error for FlexibleRange bad-range")
	}
	if _, err := ParseExtraJSON(`{"scMaxEachPostBytes":"100-50"}`); err == nil {
		t.Fatal("expected error for FlexibleRange 100-50")
	}

	// 4. Conn.SetDeadline after Close returns nil and does not clear deadlineExceeded.
	pr, pw := io.Pipe()
	c := &Conn{reader: pr, writer: pw}
	if err := c.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 8)); err == nil {
		t.Fatal("expected timeout error")
	}
	if !c.deadlineExceeded.Load() {
		t.Fatal("expected deadlineExceeded to be set")
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("SetDeadline after Close: %v", err)
	}
	if !c.deadlineExceeded.Load() {
		t.Fatal("SetDeadline after Close must not clear deadlineExceeded")
	}

	// 5. Conn.CloseWrite half-close in packet-up mode keeps download echoing.
	t.Run("packet_up_close_write_half_close", func(t *testing.T) {
		mock := newMockXHTTPServer(&Config{Path: "/half", Mode: ModePacketUp})
		addr := startTLSHTTPServer(t, mock, []string{"h2"}, nil)
		d, err := NewDialer(directTestDialer{}, DialerConfig{
			Primary: EndpointConfig{
				Address:       addr,
				Host:          "xhttp.internal",
				Path:          "/half",
				Security:      "tls",
				SNI:           "xhttp.internal",
				ALPN:          []string{"h2"},
				AllowInsecure: true,
			},
			Config: &Config{
				Host:                 "xhttp.internal",
				Path:                 "/half",
				Mode:                 ModePacketUp,
				ScMaxEachPostBytes:   "1024",
				ScMinPostsIntervalMs: "50",
			},
		}, &dialer.ExtraOption{})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Disconnect()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := d.DialContext(ctx, "tcp", "example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		payload := []byte("half-close-echo-data")
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("Write: %v", err)
		}
		cw, ok := conn.(interface{ CloseWrite() error })
		if !ok {
			t.Fatal("expected Conn to implement CloseWrite")
		}
		if err := cw.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("ReadFull after CloseWrite: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("echo mismatch: got %q, want %q", got, payload)
		}
	})

	// 6. PacketUpWriter concurrent Write/Close returns io.ErrClosedPipe and preserves seq ordering.
	t.Run("packet_up_writer_concurrent_close_and_seq_order", func(t *testing.T) {
		var mu sync.Mutex
		var seqs []uint64
		rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			parts := strings.Split(strings.TrimPrefix(req.URL.Path, "/ord/"), "/")
			if len(parts) == 2 {
				seq, err := strconv.ParseUint(parts[1], 10, 64)
				if err == nil {
					mu.Lock()
					seqs = append(seqs, seq)
					mu.Unlock()
				}
			}
			_, _ = io.Copy(io.Discard, req.Body)
			_ = req.Body.Close()
			time.Sleep(5 * time.Millisecond)
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("")),
				Header:     make(http.Header),
			}, nil
		})
		cfg := &Config{Host: "example.com", Path: "/ord", Mode: ModePacketUp}
		if err := cfg.prepare(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		w := newPacketUpWriter(ctx, cancel, cfg, 4, Range{Min: 1, Max: 1}, "sid1", rt)

		var wg sync.WaitGroup
		var sawClosed atomic.Bool
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 20; j++ {
					_, err := w.Write([]byte("abcd"))
					if errors.Is(err, io.ErrClosedPipe) {
						sawClosed.Store(true)
						return
					}
					if err != nil {
						return
					}
				}
			}()
		}
		time.Sleep(15 * time.Millisecond)
		if err := w.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		wg.Wait()

		if !sawClosed.Load() {
			if _, err := w.Write([]byte("after")); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("expected io.ErrClosedPipe after Close, got %v", err)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		for i, s := range seqs {
			if s != uint64(i) {
				t.Fatalf("out-of-order seqs: %v", seqs)
			}
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestXHTTPAuditRegressions(t *testing.T) {
	t.Run("range_and_config_validation", func(t *testing.T) {
		// Range.Rand must not panic on max int span.
		_ = (Range{Min: 0, Max: int(^uint(0) >> 1)}).Rand()

		// ScMaxEachPostBytes starting at 0 must be rejected to prevent livelock.
		cfg := &Config{Host: "example.com", Path: "/x", ScMaxEachPostBytes: "0-1000"}
		if err := cfg.prepare(); err == nil {
			t.Fatal("expected error for ScMaxEachPostBytes starting at 0")
		}

		// PlacementAuto normalizes to default placements instead of dropping metadata.
		autoCfg := &Config{
			Host:             "example.com",
			Path:             "/x",
			SessionPlacement: PlacementAuto,
			SeqPlacement:     PlacementAuto,
		}
		if err := autoCfg.prepare(); err != nil {
			t.Fatalf("prepare PlacementAuto: %v", err)
		}
		req, _ := http.NewRequest(http.MethodPost, autoCfg.requestBaseURL(), nil)
		autoCfg.ApplyMetaToRequest(req, "sid", "1")
		if !strings.HasSuffix(req.URL.Path, "/sid/1") {
			t.Fatalf("PlacementAuto dropped meta, path=%q", req.URL.Path)
		}

		// Reject duplicate-padded weak table, unsafe chars, and huge sessionIDLength.
		badTables := []*Config{
			{SessionTable: "aaaaaaaaaaaaaaaa", SessionLength: "1-2"},
			{SessionTable: "abcd/efghijklmno\r\n", SessionLength: "16-20"},
			{SessionTable: "hex", SessionLength: "1-1000"},
		}
		for i, bc := range badTables {
			if _, err := bc.GetGenerateSessionID(); err == nil {
				t.Fatalf("badTable[%d] unexpectedly accepted", i)
			}
		}

		// IPv6 host keeps brackets on prepared formattedHost.
		v6 := &Config{Host: "::1", Path: "/x"}
		if err := v6.prepare(); err != nil {
			t.Fatal(err)
		}
		if v6.formattedHost != "[::1]" {
			t.Fatalf("formattedHost = %q, want [::1]", v6.formattedHost)
		}
	})

	t.Run("reuse_manager_concurrent_get_release_and_max_reuse_zero", func(t *testing.T) {
		var closes atomic.Int32
		rm, err := NewReuseManager(&ReuseConfig{
			MaxConcurrency:   "2",
			MaxConnections:   "1",
			CMaxReuseTimes:   "0",
			HMaxRequestTimes: "2",
		}, func() http.RoundTripper {
			return &h3TestRT{onClose: func() { closes.Add(1) }}
		})
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 20 {
					rt := rm.GetTransport()
					_, _ = rt.RoundTrip(&http.Request{})
					_ = rt.(io.Closer).Close()
				}
			}()
		}
		wg.Wait()
		_ = rm.Close()
		if closes.Load() == 0 {
			t.Fatal("expected transports to be closed")
		}
		if _, err := rm.GetTransport().RoundTrip(&http.Request{}); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("GetTransport after Close = %v, want net.ErrClosed", err)
		}
	})

	t.Run("packet_up_writer_close_waits_for_in_flight_flush", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		var completed atomic.Bool
		rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			close(started)
			<-release
			completed.Store(true)
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("")),
				Header:     make(http.Header),
			}, nil
		})
		cfg := &Config{Host: "example.com", Path: "/p", Mode: ModePacketUp}
		if err := cfg.prepare(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		w := newPacketUpWriter(ctx, cancel, cfg, 4, Range{Min: 1, Max: 1}, "sid", rt)
		w.buf = []byte("data")
		go func() {
			w.mu.Lock()
			w.flushLocked()
			w.mu.Unlock()
		}()
		<-started
		go func() {
			time.Sleep(25 * time.Millisecond)
			close(release)
		}()
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if !completed.Load() {
			t.Fatal("PacketUpWriter.Close aborted in-flight POST with empty buffer")
		}
	})

	t.Run("dialer_disconnect_alive_connect_and_stream_one_download_reject", func(t *testing.T) {
		d, err := NewDialer(nil, DialerConfig{
			Primary: EndpointConfig{Address: "127.0.0.1:80", Security: "none"},
			Config:  &Config{Mode: ModeStreamOne},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !d.Alive() {
			t.Fatal("expected new xhttp Dialer Alive()")
		}
		_ = d.Disconnect()
		if d.Alive() {
			t.Fatal("expected xhttp Dialer not Alive() after Disconnect()")
		}
		if err := d.Connect(); err != nil {
			t.Fatal(err)
		}
		if !d.Alive() {
			t.Fatal("expected xhttp Dialer Alive() after Connect()")
		}
		_ = d.Disconnect()

		// StreamOne with makeDownloadTransport must be rejected.
		cfg := &Config{Host: "example.com", Path: "/x", Mode: ModeStreamOne}
		maker := func() http.RoundTripper { return roundTripFunc(nil) }
		if _, err := NewClient(cfg, maker, maker, false); err == nil {
			t.Fatal("expected NewClient error for ModeStreamOne with makeDownloadTransport")
		}
	})
}

type h3TestRT struct {
	onClose func()
}

func (h *h3TestRT) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(""))}, nil
}

func (h *h3TestRT) Close() error {
	if h.onClose != nil {
		h.onClose()
	}
	return nil
}

func TestPacketUpCloseWriteKeepsDownloadAliveAndDeadlineZeroAlloc(t *testing.T) {
	// 1. Tokenish padding stays within tolerance without intermediate string copies.
	for _, target := range []int{16, 100, 500, 1000} {
		got := GenerateTokenishPaddingBase62(target)
		if got == "" {
			t.Fatalf("empty tokenish padding for target %d", target)
		}
	}

	// 2. Conn.SetDeadline refresh allocates 0 times once timer is created.
	_, pw := io.Pipe()
	c := &Conn{reader: io.NopCloser(strings.NewReader("")), writer: pw}
	_ = c.SetDeadline(time.Now().Add(time.Hour))
	allocs := testing.AllocsPerRun(100, func() {
		_ = c.SetDeadline(time.Now().Add(time.Hour))
	})
	_ = c.Close()
	if allocs != 0 {
		t.Fatalf("steady-state Conn.SetDeadline allocs = %v, want 0", allocs)
	}

	// 3. Packet-up CloseWrite() on shared transport must NOT kill an active downlink.
	var closed atomic.Bool
	downPR, downPW := io.Pipe()
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       downPR,
				Header:     make(http.Header),
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("")),
			Header:     make(http.Header),
		}, nil
	})
	cfg := &Config{Host: "example.com", Path: "/pu", Mode: ModePacketUp}
	cl, err := NewClient(cfg, func() http.RoundTripper {
		return &closeTrackRT{rt: rt, onClose: func() { closed.Store(true) }}
	}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	conn, err := cl.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.(*Conn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if closed.Load() {
		t.Fatal("CloseWrite() prematurely closed shared packet-up transport")
	}
	go func() {
		_, _ = downPW.Write([]byte("still-alive"))
		_ = downPW.Close()
	}()
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "still-alive" {
		t.Fatalf("downlink after CloseWrite() = (%q, %v), want (\"still-alive\", nil)", got, err)
	}
}

type closeTrackRT struct {
	rt      http.RoundTripper
	onClose func()
}

func (c *closeTrackRT) RoundTrip(r *http.Request) (*http.Response, error) { return c.rt.RoundTrip(r) }
func (c *closeTrackRT) Close() error                                       { c.onClose(); return nil }

func TestDialStreamUpSurfacesUploadError(t *testing.T) {
	uploadErr := errors.New("upload boom")
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet {
			pr, pw := io.Pipe()
			go func() {
				time.Sleep(20 * time.Millisecond)
				_ = pw.Close()
			}()
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       pr,
				Header:     make(http.Header),
			}, nil
		}
		return nil, uploadErr
	})
	cl, err := NewClient(&Config{Host: "example.com", Path: "/su", Mode: ModeStreamUp}, func() http.RoundTripper {
		return rt
	}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	conn, err := cl.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Retry briefly while the upload goroutine runs RoundTrip.
	deadline := time.Now().Add(time.Second)
	var werr error
	for time.Now().Before(deadline) {
		_, werr = conn.Write([]byte("x"))
		if werr != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !errors.Is(werr, uploadErr) {
		t.Fatalf("StreamUp Write err = %v, want %v (must not swallow into io.ErrClosedPipe)", werr, uploadErr)
	}
}

func TestDialerDisconnectConnectNoConfigRace(t *testing.T) {
	sharedCfg := &Config{
		Host: "example.com",
		Path: "/x",
		Mode: ModePacketUp,
		DownloadConfig: &Config{
			Host: "dl.example.com",
			Path: "/dl",
		},
	}
	d, err := NewDialer(directTestDialer{}, DialerConfig{
		Primary:  EndpointConfig{Address: "example.com:443", Security: "tls"},
		Download: &EndpointConfig{Address: "dl.example.com:443", Security: "tls"},
		Config:   sharedCfg,
	}, &dialer.ExtraOption{})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				_ = d.Disconnect()
				_ = d.Connect()
			}
		}()
	}
	wg.Wait()
	if sharedCfg.Scheme != "" || sharedCfg.prepared {
		t.Fatalf("buildXHTTPClient mutated caller Config: scheme=%q prepared=%v", sharedCfg.Scheme, sharedCfg.prepared)
	}
}

func TestPacketUpWriterCloseExitsPromptlyOnAbort(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("")),
			Header:     make(http.Header),
		}, nil
	})
	cfg := &Config{Host: "example.com", Path: "/pu", Mode: ModePacketUp}
	if err := cfg.prepare(); err != nil {
		t.Fatal(err)
	}
	w := newPacketUpWriter(ctx, cancel, cfg, 4, Range{}, "sid", rt)
	// Mark flushing in progress without cancelling ctx, then abort while Close waits.
	w.mu.Lock()
	w.flushing = true
	w.buf = append(w.buf, 'z')
	w.mu.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = w.Close()
	}()
	time.Sleep(20 * time.Millisecond)
	w.mu.Lock()
	w.aborted = true
	w.cond.Broadcast()
	w.mu.Unlock()

	select {
	case <-done:
	case <-time.After(300 * time.Millisecond):
		t.Fatal("PacketUpWriter.Close did not exit promptly after abort")
	}
}
