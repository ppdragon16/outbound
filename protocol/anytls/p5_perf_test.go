package anytls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/direct"
	utls "github.com/refraction-networking/utls"
)

func TestNewSessionSingleAllocAndLazyStreams(t *testing.T) {
	conn := nopConn{}
	s := newSession(conn, 1)
	if s.streams != nil {
		t.Fatalf("expected newSession().streams to be nil (lazy), got len=%d", len(s.streams))
	}
	if s.GetPadding() == nil {
		t.Fatal("expected default padding factory to be initialized")
	}
	allocs := testing.AllocsPerRun(100, func() {
		_ = newSession(conn, 1)
	})
	if allocs != 1 {
		t.Fatalf("newSession allocs = %.2f, want 1", allocs)
	}
}

func TestIdlePoolCapAndLatencyEviction(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &Dialer{
		sessions:                 make(map[uint64]*session),
		idleSessions:             make(map[uint64]*session),
		idleSessionCheckInterval: time.Hour,
		idleSessionTimeout:       time.Hour,
		minIdleSession:           2, // maxIdle = 4
		ctx:                      ctx,
		cancel:                   cancel,
	}

	const total = 20
	sessions := make([]*session, total)
	for i := range total {
		seq := uint64(i + 1)
		s := newSession(nopConn{}, seq)
		s.onIdle = d.returnSessionToPool
		s.onClose = d.onSessionClose
		// Mix fast and slow latencies so eviction must compare dialLatency.
		s.dialLatency = time.Duration((total-i)*10) * time.Millisecond
		sessions[i] = s
		d.mu.Lock()
		d.sessions[seq] = s
		d.mu.Unlock()
	}

	for _, s := range sessions {
		d.returnSessionToPool(s)
	}

	d.mu.Lock()
	idleLen := len(d.idleSessions)
	totalLen := len(d.sessions)
	kept := make(map[uint64]bool, idleLen)
	for seq := range d.idleSessions {
		kept[seq] = true
	}
	d.mu.Unlock()

	if idleLen != 4 || totalLen != 4 {
		t.Fatalf("after cap: idle=%d sessions=%d, want 4/4", idleLen, totalLen)
	}
	// Fastest 4 are indices 16..19 (seq 17..20, latencies 40ms..10ms).
	for i, s := range sessions {
		wantKept := i >= total-4
		if kept[s.seq] != wantKept {
			t.Fatalf("session seq=%d (latency=%v): kept=%v, want %v", s.seq, s.dialLatency, kept[s.seq], wantKept)
		}
		if s.Closed() == wantKept {
			t.Fatalf("session seq=%d: Closed()=%v, want %v", s.seq, s.Closed(), !wantKept)
		}
	}
}

func TestBurstConcurrentNoSessionGoroutineExplosion(t *testing.T) {
	ts := newTestServer(t)
	d := newSessionAsConnDialer(t, ts.ln.Addr().String())
	dd := d.(*Dialer)
	dd.mu.Lock()
	dd.minIdleSession = 2 // maxIdle = 4
	dd.mu.Unlock()

	// Drain accepted server connections so none block.
	stopSrv := make(chan struct{})
	defer close(stopSrv)
	go func() {
		for {
			select {
			case <-stopSrv:
				return
			case tc := <-ts.accept:
				go func(c net.Conn) {
					defer c.Close()
					_, _ = io.Copy(io.Discard, c)
				}(tc)
			}
		}
	}()

	const n = 20
	conns := make([]net.Conn, n)
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			conns[idx], errs[idx] = d.DialContext(context.Background(), "tcp", "example.com:443")
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
	}

	gBeforeClose := runtime.NumGoroutine()
	for _, c := range conns {
		if err := c.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
	}

	dd.mu.Lock()
	idle := len(dd.idleSessions)
	total := len(dd.sessions)
	maxIdle := dd.maxIdleSessionsLocked()
	dd.mu.Unlock()

	if idle > maxIdle {
		t.Fatalf("idle=%d exceeds maxIdle=%d", idle, maxIdle)
	}
	if total != idle {
		t.Fatalf("sessions=%d != idle=%d after closing all burst conns", total, idle)
	}
	t.Logf("burst n=%d: maxIdle=%d idle=%d sessions=%d goroutines(active)=%d goroutines(after)=%d",
		n, maxIdle, idle, total, gBeforeClose, runtime.NumGoroutine())
}

type probeTrackConn struct {
	nopConn
	writes atomic.Int32
	fail   atomic.Bool
	closed atomic.Bool
}

func (c *probeTrackConn) Write(p []byte) (int, error) {
	if c.fail.Load() {
		return 0, io.ErrClosedPipe
	}
	c.writes.Add(1)
	return len(p), nil
}

func (c *probeTrackConn) Close() error {
	c.closed.Store(true)
	return nil
}

func TestUnifiedHeartbeatLoopProbesAndClosesDead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &Dialer{
		sessions:          make(map[uint64]*session),
		idleSessions:      make(map[uint64]*session),
		heartbeatInterval: 20 * time.Millisecond,
		ctx:               ctx,
		cancel:            cancel,
	}

	liveConn := &probeTrackConn{}
	live := newSession(liveConn, 1)
	live.sendPadding = false
	live.onClose = d.onSessionClose

	busyConn := &probeTrackConn{}
	busy := newSession(busyConn, 2)
	busy.sendPadding = false
	busy.onClose = d.onSessionClose
	busy.connLock.Lock() // simulate active writer holding connLock
	defer busy.connLock.Unlock()

	deadConn := &probeTrackConn{}
	deadConn.fail.Store(true)
	dead := newSession(deadConn, 3)
	dead.sendPadding = false
	dead.onClose = d.onSessionClose

	d.mu.Lock()
	d.sessions[1] = live
	d.sessions[2] = busy
	d.sessions[3] = dead
	d.mu.Unlock()

	go d.heartbeatLoop()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if liveConn.writes.Load() >= 1 && dead.Closed() {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if liveConn.writes.Load() < 1 {
		t.Fatalf("live session was not probed by heartbeatLoop (writes=%d)", liveConn.writes.Load())
	}
	if busyConn.writes.Load() != 0 {
		t.Fatalf("busy session should have been skipped via TryLock, got writes=%d", busyConn.writes.Load())
	}
	if !dead.Closed() || !deadConn.closed.Load() {
		t.Fatal("dead session was not closed after failed heartbeat probe")
	}
	d.mu.Lock()
	_, deadStillPresent := d.sessions[3]
	d.mu.Unlock()
	if deadStillPresent {
		t.Fatal("dead session still present in d.sessions")
	}
}

func TestDialerTLSSessionResumption(t *testing.T) {
	// Use a shared tls.Config so session ticket keys persist across connections.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	acceptCh := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			tc := tls.Server(c, srvCfg)
			if err := tc.Handshake(); err != nil {
				_ = tc.Close()
				continue
			}
			if _, err := io.ReadFull(tc, make([]byte, 34)); err != nil {
				_ = tc.Close()
				continue
			}
			acceptCh <- tc
		}
	}()

	zero := 0
	raw, err := NewDialer(direct.NewDirectDialer(direct.Option{}), protocol.Header{
		ProxyAddress: ln.Addr().String(),
		Password:     "testpass",
		Feature1: &Feature1{
			MinIdleSession: &zero,
			SessionAsConn:  true,
		},
		TlsConfig: &utls.Config{
			ServerName:         "example.com",
			InsecureSkipVerify: true,
		},
	})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	d := raw.(*Dialer)
	defer d.Disconnect()

	if d.tlsConfig.ClientSessionCache == nil {
		t.Fatal("expected NewDialer to configure ClientSessionCache")
	}

	// Conn #1: exchange 1 byte so client reads TLS 1.3 NewSessionTicket.
	c1, err := d.DialContext(context.Background(), "tcp", "target.example.com:80")
	if err != nil {
		t.Fatalf("dial #1: %v", err)
	}
	tc1 := <-acceptCh
	sc1 := c1.(*sessionConn)
	srvDone1 := make(chan struct{})
	go func() {
		defer close(srvDone1)
		defer tc1.Close()
		clientHandshake(t, tc1)
		_ = testWriteFrame(tc1, cmdPSH, sc1.id, []byte{0x42})
		_ = testWriteFrame(tc1, cmdFIN, sc1.id, nil)
	}()
	buf := make([]byte, 1)
	if _, err := io.ReadFull(c1, buf); err != nil {
		t.Fatalf("read #1: %v", err)
	}
	_ = c1.Close()
	<-srvDone1

	// Conn #2: fresh TCP+TLS handshake must resume using the cached session ticket.
	c2, err := d.DialContext(context.Background(), "tcp", "target.example.com:80")
	if err != nil {
		t.Fatalf("dial #2: %v", err)
	}
	defer c2.Close()
	tc2 := <-acceptCh
	defer tc2.Close()

	tconn, ok := c2.(*sessionConn).session.conn.(*utls.Conn)
	if !ok {
		t.Fatalf("expected *utls.Conn, got %T", c2.(*sessionConn).session.conn)
	}
	if !tconn.ConnectionState().DidResume {
		t.Fatal("expected second TLS handshake to resume session via ClientSessionCache")
	}
}
