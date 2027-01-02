package server

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/masque"
)

func TestParseUDPPath(t *testing.T) {
	valid := []struct {
		path string
		want string
	}{
		{"/.well-known/masque/udp/127.0.0.1/53/", "127.0.0.1:53"},
		{"/.well-known/masque/udp/127.0.0.1/53", "127.0.0.1:53"},
		{"/.well-known/masque/udp/2001%3Adb8%3A%3A1/443/", "[2001:db8::1]:443"},
		{"/.well-known/masque/udp/example.com/8443/", "example.com:8443"},
	}
	for _, tc := range valid {
		t.Run("valid_"+tc.path, func(t *testing.T) {
			got, err := parseUDPPath(tc.path)
			if err != nil {
				t.Fatalf("parseUDPPath(%q) error = %v", tc.path, err)
			}
			if got != tc.want {
				t.Fatalf("parseUDPPath(%q) = %q, want %q", tc.path, got, tc.want)
			}
		})
	}

	invalid := []string{
		"/wrong/prefix/1.1.1.1/53/",
		"/.well-known/masque/udp/a/b/53/",
		"/.well-known/masque/udp/1.1.1.1/53//",
		"/.well-known/masque/udp/evil.com%2Fextra/53/",
		"/.well-known/masque/udp/%5B::1%5D/53/",
		"/.well-known/masque/udp/fe80%3A%3A1%25eth0/53/",
		"/.well-known/masque/udp/example.com%3A80/53/",
		"/.well-known/masque/udp/bad%00host/53/",
		"/.well-known/masque/udp/user%40example.com/53/",
		"/.well-known/masque/udp//53/",
		"/.well-known/masque/udp/%20/53/",
		"/.well-known/masque/udp/127.0.0.1/0/",
		"/.well-known/masque/udp/127.0.0.1/65536/",
		"/.well-known/masque/udp/127.0.0.1/notaport/",
		"/.well-known/masque/udp/127.0.0.1/",
	}
	for _, p := range invalid {
		t.Run("invalid_"+p, func(t *testing.T) {
			if got, err := parseUDPPath(p); err == nil {
				t.Fatalf("parseUDPPath(%q) = %q, want error", p, got)
			}
		})
	}
}

func TestParseTargetValidation(t *testing.T) {
	valid := []struct {
		addr string
		want string
	}{
		{"127.0.0.1:443", "127.0.0.1:443"},
		{"[2001:db8::1]:53", "[2001:db8::1]:53"},
		{"example.com:80", "example.com:80"},
	}
	for _, tc := range valid {
		got, err := parseTarget("tcp", tc.addr, nil)
		if err != nil || got != tc.want {
			t.Fatalf("parseTarget(%q) = (%q, %v), want (%q, nil)", tc.addr, got, err, tc.want)
		}
	}

	invalid := []string{
		":443",
		"127.0.0.1:0",
		"127.0.0.1:70000",
		"127.0.0.1:abc",
		"no-port",
		"[::1%lo]:443",
		"[fe80::1%eth0]:53",
	}
	for _, addr := range invalid {
		if got, err := parseTarget("tcp", addr, nil); err == nil {
			t.Fatalf("parseTarget(%q) = %q, want error", addr, got)
		}
	}
}

func TestIsUpgradeConnectUDP(t *testing.T) {
	cases := []struct {
		name string
		conn []string
		upg  []string
		want bool
	}{
		{"exact", []string{"Upgrade"}, []string{"connect-udp"}, true},
		{"multi_token_mixed_case", []string{"keep-alive, uPgRaDe"}, []string{"h2c, Connect-UDP"}, true},
		{"missing_connection", nil, []string{"connect-udp"}, false},
		{"wrong_upgrade", []string{"Upgrade"}, []string{"websocket"}, false},
		{"connection_only", []string{"Upgrade"}, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://proxy.test/.well-known/masque/udp/127.0.0.1/53/", nil)
			for _, v := range tc.conn {
				req.Header.Add("Connection", v)
			}
			for _, v := range tc.upg {
				req.Header.Add("Upgrade", v)
			}
			if got := isUpgradeConnectUDP(req); got != tc.want {
				t.Fatalf("isUpgradeConnectUDP() = %v, want %v", got, tc.want)
			}
		})
	}
}

type coalescingWriter struct {
	mu           sync.Mutex
	buf          bytes.Buffer
	writes       int
	firstEntered chan struct{}
	releaseFirst chan struct{}
	once         sync.Once
}

func (w *coalescingWriter) Write(p []byte) (int, error) {
	w.once.Do(func() {
		close(w.firstEntered)
		<-w.releaseFirst
	})
	w.mu.Lock()
	defer w.mu.Unlock()
	w.writes++
	return w.buf.Write(p)
}

func TestCapsuleWriteQueueBatching(t *testing.T) {
	cw := &coalescingWriter{
		firstEntered: make(chan struct{}),
		releaseFirst: make(chan struct{}),
	}
	var flushes atomic.Int32
	q := newCapsuleWriteQueue(cw, func() error {
		flushes.Add(1)
		return nil
	}, nil)

	const total = 20
	want := make([]string, total)
	for i := 0; i < total; i++ {
		want[i] = fmt.Sprintf("pkt-%02d", i)
	}

	if err := q.Enqueue([]byte(want[0])); err != nil {
		t.Fatalf("enqueue 0: %v", err)
	}
	<-cw.firstEntered
	for i := 1; i < total; i++ {
		if err := q.Enqueue([]byte(want[i])); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}
	close(cw.releaseFirst)

	deadline := time.Now().Add(2 * time.Second)
	for int(flushes.Load()) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	q.Close(nil)

	cw.mu.Lock()
	writes := cw.writes
	wire := append([]byte(nil), cw.buf.Bytes()...)
	cw.mu.Unlock()

	if writes >= total {
		t.Fatalf("expected coalesced writes < %d, got %d", total, writes)
	}
	if int(flushes.Load()) != writes {
		t.Fatalf("flushes = %d, writes = %d, want equal (one flush per batch)", flushes.Load(), writes)
	}

	r := bytes.NewReader(wire)
	for i, w := range want {
		raw, payload, err := masque.ReadDatagramCapsule(r)
		if err != nil {
			t.Fatalf("read capsule %d: %v", i, err)
		}
		got := string(payload)
		pool.PutBuffer(raw)
		if got != w {
			t.Fatalf("capsule %d = %q, want %q", i, got, w)
		}
	}
	if _, _, err := masque.ReadDatagramCapsule(r); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after %d capsules, got %v", total, err)
	}
}

type blockingWriter struct {
	entered chan struct{}
	unblock chan struct{}
	once    sync.Once
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered) })
	<-w.unblock
	return 0, io.ErrClosedPipe
}

func TestCapsuleWriteQueueSlowClientDropsAndUnblocks(t *testing.T) {
	bw := &blockingWriter{
		entered: make(chan struct{}),
		unblock: make(chan struct{}),
	}
	var errCalled atomic.Bool
	q := newCapsuleWriteQueue(bw, nil, func() {
		errCalled.Store(true)
	})

	if err := q.Enqueue([]byte("trigger")); err != nil {
		t.Fatalf("initial enqueue: %v", err)
	}
	<-bw.entered

	// Enqueue well over capacity: must never block the producer.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < capsuleQueueCapacity+50; i++ {
			_ = q.Enqueue([]byte("drop-or-queue"))
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		close(bw.unblock)
		t.Fatal("Enqueue blocked on slow client")
	}

	var unblocked atomic.Bool
	var unblockOnce sync.Once
	start := time.Now()
	q.Close(func() {
		unblockOnce.Do(func() {
			unblocked.Store(true)
			close(bw.unblock)
		})
	})
	if time.Since(start) > 2*time.Second {
		t.Fatalf("Close took too long: %v", time.Since(start))
	}
	if !unblocked.Load() {
		t.Fatal("expected Close to invoke unblockWrite for stalled writer")
	}
	if !errCalled.Load() {
		t.Fatal("expected onErr to be invoked on writer error")
	}
}

type failingFlushRW struct {
	header   http.Header
	status   atomic.Int32
	flushErr error
	flushes  atomic.Int32
}

func (w *failingFlushRW) Header() http.Header         { return w.header }
func (w *failingFlushRW) WriteHeader(code int)        { w.status.Store(int32(code)) }
func (w *failingFlushRW) Write(p []byte) (int, error) { return len(p), nil }
func (w *failingFlushRW) FlushError() error {
	if w.flushes.Add(1) >= 2 {
		return w.flushErr
	}
	return nil
}

func TestServeHTTPExtendedConnectAndH1Validation(t *testing.T) {
	srv, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cases := []struct {
		name string
		req  func() *http.Request
		want int
	}{
		{
			name: "h3_unsupported_connect_ip",
			req: func() *http.Request {
				r := httptest.NewRequest(http.MethodConnect, "https://proxy.test/.well-known/masque/ip/", nil)
				r.Proto = "connect-ip"
				r.ProtoMajor = 3
				return r
			},
			want: http.StatusNotImplemented,
		},
		{
			name: "h2_unsupported_websocket",
			req: func() *http.Request {
				r := httptest.NewRequest(http.MethodConnect, "https://proxy.test/", nil)
				r.Proto = "HTTP/2.0"
				r.ProtoMajor = 2
				r.Header.Set(":protocol", "websocket")
				return r
			},
			want: http.StatusNotImplemented,
		},
		{
			name: "h3_case_sensitive_CONNECT_UDP",
			req: func() *http.Request {
				r := httptest.NewRequest(http.MethodConnect, "https://proxy.test/.well-known/masque/udp/127.0.0.1/53/", nil)
				r.Proto = "CONNECT-UDP"
				r.ProtoMajor = 3
				return r
			},
			want: http.StatusNotImplemented,
		},
		{
			name: "http10_upgrade_rejected",
			req: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "http://proxy.test/.well-known/masque/udp/127.0.0.1/53/", nil)
				r.Proto = "HTTP/1.0"
				r.ProtoMajor = 1
				r.ProtoMinor = 0
				r.Header.Set("Connection", "Upgrade")
				r.Header.Set("Upgrade", "connect-udp")
				return r
			},
			want: http.StatusMethodNotAllowed,
		},
		{
			name: "h11_upgrade_with_body_rejected",
			req: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "http://proxy.test/.well-known/masque/udp/127.0.0.1/53/", bytes.NewReader([]byte("x")))
				r.Proto = "HTTP/1.1"
				r.ProtoMajor = 1
				r.ProtoMinor = 1
				r.ContentLength = 1
				r.Header.Set("Connection", "Upgrade")
				r.Header.Set("Upgrade", "connect-udp")
				return r
			},
			want: http.StatusBadRequest,
		},
		{
			name: "h11_connect_non_authority_path_rejected",
			req: func() *http.Request {
				r := httptest.NewRequest(http.MethodConnect, "/path", nil)
				r.Host = "127.0.0.1:443"
				r.Proto = "HTTP/1.1"
				r.ProtoMajor = 1
				r.ProtoMinor = 1
				return r
			},
			want: http.StatusBadRequest,
		},
		{
			name: "h11_connect_with_body_rejected",
			req: func() *http.Request {
				r := httptest.NewRequest(http.MethodConnect, "http://127.0.0.1:443", bytes.NewReader([]byte("body")))
				r.URL.Path = ""
				r.Host = "127.0.0.1:443"
				r.Proto = "HTTP/1.1"
				r.ProtoMajor = 1
				r.ProtoMinor = 1
				r.ContentLength = 4
				return r
			},
			want: http.StatusBadRequest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, tc.req())
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
		})
	}
}

func TestFlushWriterPropagatesError(t *testing.T) {
	wantErr := errors.New("h2 flush failed")
	rw := &failingFlushRW{header: make(http.Header), flushErr: wantErr}
	rc := http.NewResponseController(rw)
	fw := flushWriter{w: rw, flush: rc.Flush}
	if _, err := fw.Write([]byte("first")); err != nil {
		t.Fatalf("first write err = %v, want nil", err)
	}
	if _, err := fw.Write([]byte("second")); !errors.Is(err, wantErr) {
		t.Fatalf("second write err = %v, want %v", err, wantErr)
	}
}

func TestCapsuleWriteQueueSinglePacketAndStopPriority(t *testing.T) {
	var buf bytes.Buffer
	q := newCapsuleWriteQueue(&buf, nil, nil)
	if err := q.Enqueue([]byte("solo")); err != nil {
		t.Fatalf("Enqueue solo: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	q.Close(nil)

	raw, payload, err := masque.ReadDatagramCapsule(&buf)
	if err != nil {
		t.Fatalf("ReadDatagramCapsule: %v", err)
	}
	got := string(payload)
	pool.PutBuffer(raw)
	if got != "solo" {
		t.Fatalf("got %q, want %q", got, "solo")
	}

	// Stop priority: Close must drain queued frames promptly without stalling.
	bw := &blockingWriter{entered: make(chan struct{}), unblock: make(chan struct{})}
	q2 := newCapsuleWriteQueue(bw, nil, nil)
	if err := q2.Enqueue([]byte("head")); err != nil {
		t.Fatal(err)
	}
	<-bw.entered
	for i := 0; i < 10; i++ {
		if err := q2.Enqueue([]byte("queued")); err != nil {
			t.Fatal(err)
		}
	}
	var unblocked atomic.Bool
	q2.Close(func() {
		unblocked.Store(true)
		close(bw.unblock)
	})
	if !unblocked.Load() {
		t.Fatal("expected unblockWrite to be called for stalled writer")
	}
}

func TestServeUDPH2FlushErrorTearsDown(t *testing.T) {
	wantErr := errors.New("h2 stream reset")
	rw := &failingFlushRW{header: make(http.Header), flushErr: wantErr}
	reqR, reqW := io.Pipe()
	defer reqW.Close()

	srv, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	go func() {
		b := make([]byte, 64)
		for {
			n, from, err := udpConn.ReadFromUDP(b)
			if err != nil {
				return
			}
			_, _ = udpConn.WriteToUDP(b[:n], from)
		}
	}()

	targetPort := udpConn.LocalAddr().(*net.UDPAddr).Port
	req := &http.Request{
		Method:     http.MethodConnect,
		Proto:      "HTTP/2.0",
		ProtoMajor: 2,
		ProtoMinor: 0,
		Host:       "proxy.test",
		URL: &url.URL{
			Scheme: "https",
			Host:   "proxy.test",
			Path:   fmt.Sprintf("/.well-known/masque/udp/127.0.0.1/%d/", targetPort),
		},
		Header: http.Header{
			":protocol":        []string{"connect-udp"},
			"Capsule-Protocol": []string{"?1"},
		},
		Body: reqR,
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.ServeHTTP(rw, req)
	}()

	writeErr := make(chan error, 1)
	go func() {
		writeErr <- masque.WriteDatagramCapsule(reqW, []byte("ping"))
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = reqW.Close()
		t.Fatalf("serveUDPH2 did not tear down promptly after FlushError (status=%d flushes=%d)", rw.status.Load(), rw.flushes.Load())
	}
	if rw.status.Load() != http.StatusOK {
		t.Fatalf("status = %d, want 200", rw.status.Load())
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("WriteDatagramCapsule: %v", err)
	}
	if rw.flushes.Load() < 2 {
		t.Fatalf("flushes = %d, want >= 2", rw.flushes.Load())
	}
}
