package masque

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/pool"
	quic "github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/http3"
	"github.com/daeuniverse/quic-go/quicvarint"
	utls "github.com/refraction-networking/utls"
)

func TestSingleFlightDialCancelIsolation(t *testing.T) {
	proxyAddr := startH3Proxy(t)

	var dialCalls atomic.Int32
	firstEntered := make(chan struct{})
	var firstOnce sync.Once

	c, err := NewClient(proxyAddr, "masque.test", true,
		WithPacketConnDialer(func(ctx context.Context, addr string) (net.PacketConn, error) {
			n := dialCalls.Add(1)
			if n == 1 {
				firstOnce.Do(func() { close(firstEntered) })
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return net.ListenUDP("udp", nil)
		}),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	ctxA, cancelA := context.WithCancel(context.Background())
	ctxB, cancelB := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelB()

	errA := make(chan error, 1)
	go func() {
		_, err := c.acquireConn(ctxA)
		errA <- err
	}()

	<-firstEntered

	slotB := make(chan *h3ConnSlot, 1)
	errB := make(chan error, 1)
	go func() {
		s, err := c.acquireConn(ctxB)
		if err != nil {
			errB <- err
			return
		}
		slotB <- s
	}()

	// Wait until caller B is queued on caller A's dialOffer (or bounded poll)
	// before canceling A so the test doesn't pass vacuously under load.
	time.Sleep(100 * time.Millisecond)
	cancelA()

	if err := <-errA; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected caller A canceled, got %v", err)
	}

	select {
	case s := <-slotB:
		c.releaseSlot(s)
	case err := <-errB:
		t.Fatalf("caller B should have recovered after caller A canceled, got %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for caller B to acquire connection")
	}

	if got := dialCalls.Load(); got != 2 {
		t.Fatalf("expected 2 dial calls, got %d", got)
	}
}

func startStreamLimitedH3Proxy(t *testing.T, maxIncomingStreams int64) (string, *atomic.Int32) {
	t.Helper()
	var conns atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
		str := w.(http3.HTTPStreamer).HTTPStream()
		buf := make([]byte, 1024)
		for {
			n, err := str.Read(buf)
			if n > 0 {
				if _, werr := str.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	})
	srv := &http3.Server{
		Handler:         handler,
		TLSConfig:       &utls.Config{Certificates: []utls.Certificate{selfSignedCert(t)}},
		EnableDatagrams: true,
		QUICConfig: &quic.Config{
			EnableDatagrams:    true,
			MaxIncomingStreams: maxIncomingStreams,
		},
		ConnContext: func(ctx context.Context, _ quic.Connection) context.Context {
			conns.Add(1)
			return ctx
		},
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(pc)
	t.Cleanup(func() {
		_ = srv.Close()
		_ = pc.Close()
	})
	return pc.LocalAddr().String(), &conns
}

func TestStreamLimitAutoExpandAndDrain(t *testing.T) {
	proxyAddr, connCount := startStreamLimitedH3Proxy(t, 2)
	c, err := NewClient(proxyAddr, "masque.test", true, WithStrictConnect())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c1, err := c.DialContext(ctx, "tcp", "a.test:443")
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	c2, err := c.DialContext(ctx, "tcp", "b.test:443")
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	// Third concurrent stream hits MaxIncomingStreams=2 and must auto-expand.
	c3, err := c.DialContext(ctx, "tcp", "c.test:443")
	if err != nil {
		t.Fatalf("dial c3 (auto-expand): %v", err)
	}

	if got := connCount.Load(); got < 2 {
		t.Fatalf("expected auto-expansion to >=2 QUIC connections, got %d", got)
	}

	// All three streams (two draining, one active) must continue echoing cleanly.
	for i, conn := range []net.Conn{c1, c2, c3} {
		msg := []byte{byte('A' + i), 'o', 'k'}
		if _, err := conn.Write(msg); err != nil {
			t.Fatalf("write c%d: %v", i+1, err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("read c%d: %v", i+1, err)
		}
		if !bytes.Equal(msg, buf) {
			t.Fatalf("c%d echo mismatch: got %q want %q", i+1, buf, msg)
		}
	}

	c.mu.Lock()
	drainingBefore := len(c.draining)
	c.mu.Unlock()
	if drainingBefore != 1 {
		t.Fatalf("expected 1 draining connection while c1/c2 open, got %d", drainingBefore)
	}

	_ = c1.Close()
	_ = c2.Close()

	c.mu.Lock()
	drainingAfter := len(c.draining)
	c.mu.Unlock()
	if drainingAfter != 0 {
		t.Fatalf("expected drained connection reclaimed after c1/c2 close, got %d", drainingAfter)
	}
	_ = c3.Close()
}

func TestConnectionRotation(t *testing.T) {
	proxyAddr, connCount := startStreamLimitedH3Proxy(t, 16)
	c, err := NewClient(proxyAddr, "masque.test", true,
		WithStrictConnect(),
		WithConnectionRotation(80*time.Millisecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c1, err := c.DialContext(ctx, "tcp", "old.test:443")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(110 * time.Millisecond)

	c2, err := c.DialContext(ctx, "tcp", "new.test:443")
	if err != nil {
		t.Fatal(err)
	}
	if got := connCount.Load(); got != 2 {
		t.Fatalf("expected rotation to create 2nd connection, got %d", got)
	}

	// Old stream on draining conn still works.
	if _, err := c1.Write([]byte("still-alive")); err != nil {
		t.Fatalf("write old stream: %v", err)
	}
	buf := make([]byte, len("still-alive"))
	if _, err := io.ReadFull(c1, buf); err != nil {
		t.Fatalf("read old stream: %v", err)
	}
	if string(buf) != "still-alive" {
		t.Fatalf("unexpected echo: %q", buf)
	}

	_ = c1.Close()
	c.mu.Lock()
	draining := len(c.draining)
	c.mu.Unlock()
	if draining != 0 {
		t.Fatalf("expected rotated conn reclaimed after close, got %d draining", draining)
	}
	_ = c2.Close()
}

func startCapsuleEchoH3Proxy(t *testing.T) string {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Proto != connectUDPProtocol {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Capsule-Protocol", "?1")
		w.WriteHeader(http.StatusOK)
		str := w.(http3.HTTPStreamer).HTTPStream()
		for {
			rawBuf, payload, err := ReadDatagramCapsule(str)
			if err != nil {
				return
			}
			werr := WriteDatagramCapsule(str, payload)
			pool.PutBuffer(rawBuf)
			if werr != nil {
				return
			}
		}
	})
	srv := &http3.Server{
		Handler:         handler,
		TLSConfig:       &utls.Config{Certificates: []utls.Certificate{selfSignedCert(t)}},
		EnableDatagrams: true,
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(pc)
	t.Cleanup(func() {
		_ = srv.Close()
		_ = pc.Close()
	})
	return pc.LocalAddr().String()
}

func TestCapsuleFallbackRoundTripAndDefaultReceive(t *testing.T) {
	t.Run("oversized payload with capsule fallback", func(t *testing.T) {
		proxyAddr := startCapsuleEchoH3Proxy(t)
		c, err := NewClient(proxyAddr, "masque.test", true, WithCapsuleFallback())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()

		pc, err := c.ListenPacket(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()

		payload := bytes.Repeat([]byte{0x5A}, 4096)
		target := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:5353"))
		if n, err := pc.WriteTo(payload, target); err != nil || n != len(payload) {
			t.Fatalf("WriteTo 4096B = (%d, %v), want (%d, nil)", n, err, len(payload))
		}

		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		recv := make([]byte, 8192)
		n, _, err := pc.ReadFrom(recv)
		if err != nil {
			t.Fatalf("ReadFrom capsule echo: %v", err)
		}
		if !bytes.Equal(payload, recv[:n]) {
			t.Fatalf("payload mismatch: got %d bytes, want %d bytes", n, len(payload))
		}
	})

	t.Run("default client receives server capsule and rejects oversized send", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Capsule-Protocol", "?1")
			w.WriteHeader(http.StatusOK)
			str := w.(http3.HTTPStreamer).HTTPStream()
			_ = WriteDatagramCapsule(str, []byte("from-server-capsule"))
			// Keep stream open briefly until client closes.
			_, _ = io.Copy(io.Discard, str)
		})
		srv := &http3.Server{
			Handler:         handler,
			TLSConfig:       &utls.Config{Certificates: []utls.Certificate{selfSignedCert(t)}},
			EnableDatagrams: true,
		}
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		go srv.Serve(udpConn)
		t.Cleanup(func() {
			_ = srv.Close()
			_ = udpConn.Close()
		})

		c, err := NewClient(udpConn.LocalAddr().String(), "masque.test", true)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()

		pc, err := c.ListenPacket(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()

		target := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.2:53"))
		if _, err := pc.WriteTo(make([]byte, maxDatagramSize+1), target); err == nil {
			t.Fatal("default client should reject >maxDatagramSize send")
		}
		if _, err := pc.WriteTo([]byte("trigger"), target); err != nil {
			t.Fatalf("WriteTo trigger: %v", err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 256)
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("ReadFrom server capsule: %v", err)
		}
		if string(buf[:n]) != "from-server-capsule" {
			t.Fatalf("got %q, want %q", buf[:n], "from-server-capsule")
		}
	})
}

func TestWriteDatagramCapsulesBatchAndSkipUnknown(t *testing.T) {
	var wire bytes.Buffer

	// Unknown capsule type (0x2f) with 5-byte payload.
	wire.Write(quicvarint.Append(nil, 0x2f))
	wire.Write(quicvarint.Append(nil, 5))
	wire.WriteString("skip!")

	// Empty DATAGRAM capsule (type 0, length 0).
	wire.Write(quicvarint.Append(nil, capsuleTypeDatagram))
	wire.Write(quicvarint.Append(nil, 0))

	// DATAGRAM capsule with non-zero context ID (0x03).
	wire.Write(quicvarint.Append(nil, capsuleTypeDatagram))
	wire.Write(quicvarint.Append(nil, 4))
	wire.Write([]byte{0x03, 'n', 'o', 'p'})

	// Batch of valid payloads spanning > maxCapsuleBatchSize (64 KiB).
	p1 := []byte("alpha")
	p2 := bytes.Repeat([]byte{0x11}, 40000)
	p3 := bytes.Repeat([]byte{0x22}, 40000)
	want := [][]byte{p1, p2, p3}
	if err := WriteDatagramCapsules(&wire, [][]byte{p1, nil, p2, p3}); err != nil {
		t.Fatalf("WriteDatagramCapsules: %v", err)
	}

	r := bytes.NewReader(wire.Bytes())
	for i, exp := range want {
		rawBuf, payload, err := ReadDatagramCapsule(r)
		if err != nil {
			t.Fatalf("ReadDatagramCapsule[%d]: %v", i, err)
		}
		if !bytes.Equal(payload, exp) {
			pool.PutBuffer(rawBuf)
			t.Fatalf("payload[%d] len=%d, want %d", i, len(payload), len(exp))
		}
		pool.PutBuffer(rawBuf)
	}
	if _, _, err := ReadDatagramCapsule(r); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF after last capsule, got %v", err)
	}
}

type stubIDStream struct {
	http3.RequestStream
	id quic.StreamID
}

func (s stubIDStream) StreamID() quic.StreamID { return s.id }

func TestDatagramPayloadBudgetVarint(t *testing.T) {
	const maxData = int64(1420)
	cases := []struct {
		streamID quic.StreamID
		want     int
	}{
		{0, 1418},     // quarter=0 (1B) + ctx=0 (1B) = 2B
		{256, 1417},   // quarter=64 (2B) + ctx=0 (1B) = 3B
		{65536, 1415}, // quarter=16384 (4B) + ctx=0 (1B) = 5B
		{-1, 1418},    // fallback 1B + ctx=0 (1B) = 2B
	}
	for _, tc := range cases {
		got := datagramPayloadBudget(stubIDStream{id: tc.streamID}, maxData)
		if got != tc.want {
			t.Fatalf("streamID=%d: got budget %d, want %d", tc.streamID, got, tc.want)
		}
	}
}

type spyCtxStream struct {
	http3.RequestStream
	ctxID   byte
	payload []byte
	called  atomic.Int32
}

func (s *spyCtxStream) StreamID() quic.StreamID { return 0 }
func (s *spyCtxStream) SendDatagramWithContextID(contextID byte, b []byte) error {
	s.called.Add(1)
	s.ctxID = contextID
	s.payload = append([]byte(nil), b...)
	return nil
}
func (s *spyCtxStream) SendDatagram([]byte) error {
	return errors.New("unexpected SendDatagram call when contextDatagramSender is available")
}

func TestContextDatagramSenderAndDisableCompression(t *testing.T) {
	c, err := NewClient("127.0.0.1:443", "masque.test", true)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if c.h3Transport == nil || !c.h3Transport.DisableCompression {
		t.Fatal("expected reused h3Transport with DisableCompression=true")
	}

	spy := &spyCtxStream{}
	flow := &udpFlow{
		target: netip.MustParseAddrPort("192.0.2.10:53"),
		str:    spy,
	}
	if sc, ok := flow.str.(contextDatagramSender); ok {
		flow.sendCtx = sc
	}
	pctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pc := &packetConn{
		client: c,
		ctx:    pctx,
		cancel: cancel,
		flows:  map[netip.AddrPort]*udpFlow{flow.target: flow},
		readCh: make(chan datagramMsg, 1),
	}

	want := []byte("zero-copy-udp")
	if n, err := pc.WriteToAddrPort(want, flow.target); err != nil || n != len(want) {
		t.Fatalf("WriteToAddrPort = (%d, %v), want (%d, nil)", n, err, len(want))
	}
	if spy.called.Load() != 1 || spy.ctxID != 0 || !bytes.Equal(spy.payload, want) {
		t.Fatalf("spy called=%d ctx=%d payload=%q, want 1/0/%q", spy.called.Load(), spy.ctxID, spy.payload, want)
	}
}

func TestWithPayloadMTUAndWithMTU(t *testing.T) {
	c1, err := NewClient("127.0.0.1:443", "masque.test", true, WithPayloadMTU(1400))
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	if got, want := c1.quicConf.InitialPacketSize, uint16(1400+quicPacketOverhead); got != want {
		t.Fatalf("WithPayloadMTU(1400) InitialPacketSize = %d, want %d", got, want)
	}

	c2, err := NewClient("127.0.0.1:443", "masque.test", true, WithPayloadMTU(65530))
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if got := c2.quicConf.InitialPacketSize; got != 65535 {
		t.Fatalf("WithPayloadMTU(65530) InitialPacketSize = %d, want 65535", got)
	}

	c3, err := NewClient("127.0.0.1:443", "masque.test", true, WithPayloadMTU(0))
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	if got := c3.quicConf.InitialPacketSize; got != 0 {
		t.Fatalf("WithPayloadMTU(0) InitialPacketSize = %d, want 0", got)
	}

	c4, err := NewClient("127.0.0.1:443", "masque.test", true, WithMTU(1452))
	if err != nil {
		t.Fatal(err)
	}
	defer c4.Close()
	if got := c4.quicConf.InitialPacketSize; got != 1452 {
		t.Fatalf("WithMTU(1452) InitialPacketSize = %d, want 1452", got)
	}
}

func TestWithMTUAndWithPayloadMTUOverflow(t *testing.T) {
	c1, err := NewClient("127.0.0.1:443", "masque.test", true, WithMTU(65536))
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	if got := c1.quicConf.InitialPacketSize; got != 65535 {
		t.Fatalf("WithMTU(65536) InitialPacketSize = %d, want 65535", got)
	}

	c2, err := NewClient("127.0.0.1:443", "masque.test", true, WithPayloadMTU(math.MaxInt))
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if got := c2.quicConf.InitialPacketSize; got != 65535 {
		t.Fatalf("WithPayloadMTU(math.MaxInt) InitialPacketSize = %d, want 65535", got)
	}
}

type fakeEarlyRejectConn struct {
	quic.Connection
	ctx    context.Context
	cancel context.CancelFunc
	closed atomic.Bool
}

func (f *fakeEarlyRejectConn) Context() context.Context { return f.ctx }
func (f *fakeEarlyRejectConn) CloseWithError(quic.ApplicationErrorCode, string) error {
	f.closed.Store(true)
	f.cancel()
	return nil
}

func TestErr0RTTRejectedDuringOpenRequestStreamRetiresSlot(t *testing.T) {
	// Verify abandonEarlyData retires a rejected slot even when c.zeroRTT was
	// already flipped to false by another goroutine.
	proxyAddr := startH3Proxy(t)
	c, err := NewClient(proxyAddr, "masque.test", true, WithZeroRTT())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// Seed a synthetic poisoned active slot whose OpenStreamSync returns Err0RTTRejected
	// while its Context remains live (matching quic-go's stream-map reset behavior).
	sCtx, sCancel := context.WithCancel(context.Background())
	defer sCancel()
	var closed atomic.Bool
	poisoned := &h3ConnSlot{
		closeUnderlay: func() {
			closed.Store(true)
			sCancel()
		},
	}
	poisoned.qconn = &fakeEarlyRejectConn{ctx: sCtx, cancel: sCancel}
	// First check abandonEarlyData when c.zeroRTT is already false.
	c.mu.Lock()
	c.zeroRTT = false
	c.active = poisoned
	c.mu.Unlock()

	if retry := c.abandonEarlyData(poisoned, quic.Err0RTTRejected); retry {
		t.Fatal("expected retry=false when zeroRTT was already disabled")
	}
	if !closed.Load() {
		t.Fatal("abandonEarlyData must still retire/close poisoned slot even when zeroRTT=false")
	}
	c.mu.Lock()
	active := c.active
	c.mu.Unlock()
	if active != nil {
		t.Fatal("expected poisoned slot removed from c.active")
	}

	// Verify openRequestStream retires a real-shaped rejected slot and retries onto a fresh conn.
	c2, err := NewClient(proxyAddr, "masque.test", true, WithZeroRTT())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	// Build a minimal real ClientConn backed by a connection whose OpenStreamSync returns Err0RTTRejected.
	rejCtx, rejCancel := context.WithCancel(context.Background())
	defer rejCancel()
	var rejClosed atomic.Bool
	rejQConn := &rejectingOpenQUICConn{ctx: rejCtx, cancel: rejCancel}
	rejH3 := c2.h3Transport.NewClientConn(rejQConn)
	rejSlot := &h3ConnSlot{
		h3conn:        rejH3,
		qconn:         rejQConn,
		closeUnderlay: func() { rejClosed.Store(true); rejCancel() },
	}
	c2.mu.Lock()
	c2.active = rejSlot
	c2.mu.Unlock()

	str, slot, err := c2.openRequestStream(context.Background())
	if err != nil {
		t.Fatalf("openRequestStream should recover from Err0RTTRejected, got %v", err)
	}
	str.CancelRead(0)
	str.CancelWrite(0)
	c2.releaseSlot(slot)
	if !rejClosed.Load() {
		t.Fatal("expected rejected slot to be retired and closed")
	}
	if slot == rejSlot {
		t.Fatal("expected retry to open stream on a fresh connection slot")
	}
}

type rejectingOpenQUICConn struct {
	quic.Connection
	ctx    context.Context
	cancel context.CancelFunc
}

func (r *rejectingOpenQUICConn) Context() context.Context { return r.ctx }
func (r *rejectingOpenQUICConn) OpenUniStream() (quic.SendStream, error) {
	return nil, quic.Err0RTTRejected
}
func (r *rejectingOpenQUICConn) AcceptUniStream(ctx context.Context) (quic.ReceiveStream, error) {
	<-r.ctx.Done()
	return nil, r.ctx.Err()
}
func (r *rejectingOpenQUICConn) OpenStreamSync(context.Context) (quic.Stream, error) {
	return nil, quic.Err0RTTRejected
}
func (r *rejectingOpenQUICConn) OpenStream() (quic.Stream, error) {
	return nil, quic.Err0RTTRejected
}
func (r *rejectingOpenQUICConn) CloseWithError(quic.ApplicationErrorCode, string) error {
	r.cancel()
	return nil
}

func TestDatagramDisabledCapsuleFallbackClient(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Proto != connectUDPProtocol {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Capsule-Protocol", "?1")
		w.WriteHeader(http.StatusOK)
		str := w.(http3.HTTPStreamer).HTTPStream()
		for {
			rawBuf, payload, err := ReadDatagramCapsule(str)
			if err != nil {
				return
			}
			werr := WriteDatagramCapsule(str, payload)
			pool.PutBuffer(rawBuf)
			if werr != nil {
				return
			}
		}
	})
	srv := &http3.Server{
		Handler:         handler,
		TLSConfig:       &utls.Config{Certificates: []utls.Certificate{selfSignedCert(t)}},
		EnableDatagrams: false,
		QUICConfig:      &quic.Config{EnableDatagrams: false},
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(udpConn)
	t.Cleanup(func() {
		_ = srv.Close()
		_ = udpConn.Close()
	})

	c, err := NewClient(udpConn.LocalAddr().String(), "masque.test", true)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	pc, err := c.ListenPacket(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	target := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.9:53"))
	for i, msg := range []string{"capsule-1", "capsule-2"} {
		if _, err := pc.WriteTo([]byte(msg), target); err != nil {
			t.Fatalf("WriteTo[%d]: %v", i, err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 256)
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("ReadFrom[%d]: %v", i, err)
		}
		if string(buf[:n]) != msg {
			t.Fatalf("echo[%d] = %q, want %q", i, buf[:n], msg)
		}
	}
}

type deadlineCapsuleStream struct {
	http3.RequestStream
	writeCalls atomic.Int32
	canceled   atomic.Bool
	failFirst  atomic.Bool
}

func (s *deadlineCapsuleStream) StreamID() quic.StreamID                  { return 0 }
func (s *deadlineCapsuleStream) SetWriteDeadline(time.Time) error         { return nil }
func (s *deadlineCapsuleStream) CancelRead(quic.StreamErrorCode)          { s.canceled.Store(true) }
func (s *deadlineCapsuleStream) CancelWrite(quic.StreamErrorCode)         { s.canceled.Store(true) }
func (s *deadlineCapsuleStream) Write(p []byte) (int, error) {
	s.writeCalls.Add(1)
	if s.failFirst.CompareAndSwap(true, false) {
		return 1, os.ErrDeadlineExceeded
	}
	return len(p), nil
}

func TestSendCapsuleWriteDeadlineDropsPoisonedFlow(t *testing.T) {
	target := netip.MustParseAddrPort("192.0.2.5:53")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	str := &deadlineCapsuleStream{}
	str.failFirst.Store(true)
	flow := &udpFlow{
		target:  target,
		udpAddr: net.UDPAddrFromAddrPort(target),
		str:     str,
	}
	flow.datagramsDisabled.Store(true)

	pc := &packetConn{
		ctx:    ctx,
		cancel: cancel,
		flows:  map[netip.AddrPort]*udpFlow{target: flow},
		readCh: make(chan datagramMsg, 1),
	}

	// Pre-expired deadline must NOT invoke Write and must NOT drop the flow.
	_ = pc.SetWriteDeadline(time.Now().Add(-time.Millisecond))
	if _, err := pc.WriteToAddrPort([]byte("pre-expired"), target); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded, got %v", err)
	}
	if str.writeCalls.Load() != 0 || str.canceled.Load() {
		t.Fatalf("pre-expired deadline wrote=%d canceled=%v, want 0/false", str.writeCalls.Load(), str.canceled.Load())
	}

	// Timeout mid-write MUST drop the potentially writeBroken flow so it isn't wedged.
	_ = pc.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := pc.WriteToAddrPort([]byte("mid-write-timeout"), target); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded, got %v", err)
	}
	if str.writeCalls.Load() != 1 || !str.canceled.Load() {
		t.Fatalf("mid-write timeout wrote=%d canceled=%v, want 1/true", str.writeCalls.Load(), str.canceled.Load())
	}
	pc.mu.Lock()
	_, stillPresent := pc.flows[target]
	pc.mu.Unlock()
	if stillPresent {
		t.Fatal("expected flow dropped after mid-write capsule timeout")
	}
}

func TestCapsuleMalformedAndTruncatedHandling(t *testing.T) {
	// Truncated between capsule type and length -> io.ErrUnexpectedEOF.
	if _, _, err := ReadDatagramCapsule(bytes.NewReader([]byte{0x00})); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated capsule len err = %v, want io.ErrUnexpectedEOF", err)
	}

	// Oversized capsule length (> maxCapsuleLength).
	var big bytes.Buffer
	big.Write(quicvarint.Append(nil, capsuleTypeDatagram))
	big.Write(quicvarint.Append(nil, maxCapsuleLength+1))
	if _, _, err := ReadDatagramCapsule(bytes.NewReader(big.Bytes())); err == nil {
		t.Fatal("expected error for oversized capsule length")
	}

	// Invalid context ID varint (truncated 2-byte varint).
	var badCID bytes.Buffer
	badCID.Write(quicvarint.Append(nil, capsuleTypeDatagram))
	badCID.Write(quicvarint.Append(nil, 1))
	badCID.WriteByte(0x40)
	if _, _, err := ReadDatagramCapsule(bytes.NewReader(badCID.Bytes())); err == nil {
		t.Fatal("expected error for invalid context ID varint")
	}

	// Malformed capsule in flowCapsuleReadLoop must drop the flow.
	target := netip.MustParseAddrPort("192.0.2.6:53")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	str := &readerCapsuleStream{r: bytes.NewReader(big.Bytes())}
	flow := &udpFlow{target: target, udpAddr: net.UDPAddrFromAddrPort(target), str: str}
	pc := &packetConn{
		ctx:    ctx,
		cancel: cancel,
		flows:  map[netip.AddrPort]*udpFlow{target: flow},
		readCh: make(chan datagramMsg, 1),
	}
	pc.flowWG.Add(1)
	pc.flowCapsuleReadLoop(flow)
	if !str.canceled.Load() {
		t.Fatal("expected flowCapsuleReadLoop to drop flow on malformed capsule")
	}
}

type readerCapsuleStream struct {
	http3.RequestStream
	r        io.Reader
	canceled atomic.Bool
}

func (s *readerCapsuleStream) Read(p []byte) (int, error)      { return s.r.Read(p) }
func (s *readerCapsuleStream) CancelRead(quic.StreamErrorCode) { s.canceled.Store(true) }
func (s *readerCapsuleStream) CancelWrite(quic.StreamErrorCode) {
	s.canceled.Store(true)
}

func TestClientCloseCancelsInFlightDialAndWakesWaiters(t *testing.T) {
	entered := make(chan struct{})
	dialCanceled := make(chan struct{})
	c, err := NewClient("127.0.0.1:443", "masque.test", true,
		WithPacketConnDialer(func(ctx context.Context, addr string) (net.PacketConn, error) {
			close(entered)
			<-ctx.Done()
			close(dialCanceled)
			return nil, ctx.Err()
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	leaderErr := make(chan error, 1)
	waiterErr := make(chan error, 1)
	go func() {
		_, err := c.acquireConn(context.Background())
		leaderErr <- err
	}()
	<-entered
	go func() {
		_, err := c.acquireConn(context.Background())
		waiterErr <- err
	}()
	time.Sleep(30 * time.Millisecond)

	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	select {
	case <-dialCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("Client.Close did not cancel in-flight dialSlot")
	}
	for name, ch := range map[string]chan error{"leader": leaderErr, "waiter": waiterErr} {
		select {
		case err := <-ch:
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("%s err = %v, want net.ErrClosed", name, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %s to unblock on Client.Close", name)
		}
	}
}

func TestAcquireConnInternalTimeoutDoesNotMultiplyRetries(t *testing.T) {
	var calls atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})
	c, err := NewClient("127.0.0.1:443", "masque.test", true,
		WithPacketConnDialer(func(ctx context.Context, addr string) (net.PacketConn, error) {
			calls.Add(1)
			close(entered)
			<-release
			return nil, context.DeadlineExceeded
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	leaderErr := make(chan error, 1)
	waiterErr := make(chan error, 1)
	go func() {
		_, err := c.acquireConn(context.Background())
		leaderErr <- err
	}()
	<-entered
	go func() {
		_, err := c.acquireConn(context.Background())
		waiterErr <- err
	}()
	time.Sleep(30 * time.Millisecond)
	close(release)

	if err := <-leaderErr; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("leader err = %v, want DeadlineExceeded", err)
	}
	if err := <-waiterErr; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiter err = %v, want DeadlineExceeded", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 dial call (waiter must not retry internal timeout), got %d", got)
	}
}

func TestUDPFlowSlotReclaimedAfterRotation(t *testing.T) {
	proxyAddr := startH3Proxy(t)
	c, err := NewClient(proxyAddr, "masque.test", true, WithConnectionRotation(80*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	pc1, err := c.ListenPacket(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	target := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.11:53"))
	if _, err := pc1.WriteTo([]byte("flow1"), target); err != nil {
		t.Fatal(err)
	}
	time.Sleep(110 * time.Millisecond)

	pc2, err := c.ListenPacket(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc2.Close()
	if _, err := pc2.WriteTo([]byte("flow2"), target); err != nil {
		t.Fatal(err)
	}

	c.mu.Lock()
	drainingBefore := len(c.draining)
	c.mu.Unlock()
	if drainingBefore != 1 {
		t.Fatalf("expected 1 draining slot while pc1 open, got %d", drainingBefore)
	}

	_ = pc1.Close()
	c.mu.Lock()
	drainingAfter := len(c.draining)
	c.mu.Unlock()
	if drainingAfter != 0 {
		t.Fatalf("expected draining slot reclaimed after pc1.Close(), got %d", drainingAfter)
	}
}

func TestWithBasicAuthRejectsColonInUsername(t *testing.T) {
	if _, err := NewClient("127.0.0.1:443", "masque.test", true, WithBasicAuth("a:b", "pass")); err == nil {
		t.Fatal("expected error for colon in Basic Auth username")
	}
}

func TestOpenRequestStreamCanceledContextPreservesActiveSlot(t *testing.T) {
	proxyAddr := startH3Proxy(t)
	c := newTestClient(t, proxyAddr)
	slot, err := c.acquireConn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c.releaseSlot(slot)

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := c.openRequestStream(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("openRequestStream(canceledCtx) err = %v, want context.Canceled", err)
	}
	c.mu.Lock()
	active := c.active
	draining := len(c.draining)
	c.mu.Unlock()
	if active != slot || slot.closed || slot.draining || draining != 0 {
		t.Fatalf("canceled caller disturbed healthy active slot (same=%v closed=%v draining=%v drainingLen=%d)",
			active == slot, slot.closed, slot.draining, draining)
	}
}

func TestH3SettingsDatagramDisabledRoutesFirstPacketViaCapsule(t *testing.T) {
	var sawH3Datagram atomic.Bool
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Proto != connectUDPProtocol {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Capsule-Protocol", "?1")
		w.WriteHeader(http.StatusOK)
		str := w.(http3.HTTPStreamer).HTTPStream()
		go func() {
			if _, err := str.ReceiveDatagram(r.Context()); err == nil {
				sawH3Datagram.Store(true)
			}
		}()
		for {
			rawBuf, payload, err := ReadDatagramCapsule(str)
			if err != nil {
				return
			}
			werr := WriteDatagramCapsule(str, payload)
			pool.PutBuffer(rawBuf)
			if werr != nil {
				return
			}
		}
	})
	// QUIC enables transport datagrams while HTTP/3 advertises SETTINGS_H3_DATAGRAM=0.
	srv := &http3.Server{
		Handler:         handler,
		TLSConfig:       &utls.Config{Certificates: []utls.Certificate{selfSignedCert(t)}},
		EnableDatagrams: false,
		QUICConfig:      &quic.Config{EnableDatagrams: true},
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(udpConn)
	t.Cleanup(func() {
		_ = srv.Close()
		_ = udpConn.Close()
	})

	c := newTestClient(t, udpConn.LocalAddr().String())
	slot, err := c.acquireConn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-slot.h3conn.ReceivedSettings():
	case <-time.After(3 * time.Second):
		c.releaseSlot(slot)
		t.Fatal("timed out waiting for peer SETTINGS")
	}
	c.releaseSlot(slot)

	pc, err := c.ListenPacket(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	target := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.12:53"))
	if _, err := pc.WriteTo([]byte("first-pkt"), target); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 256)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if string(buf[:n]) != "first-pkt" {
		t.Fatalf("echo = %q, want %q", buf[:n], "first-pkt")
	}
	if sawH3Datagram.Load() {
		t.Fatal("client sent forbidden H3 DATAGRAM when peer advertised SETTINGS_H3_DATAGRAM=0")
	}
}

func TestOversizedCapsuleFallbackRequiresCapsuleProtocolHeader(t *testing.T) {
	proxyAddr := startH3Proxy(t) // responds 200 OK without Capsule-Protocol: ?1
	c := newTestClient(t, proxyAddr, WithCapsuleFallback())
	pc, err := c.ListenPacket(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_, err = pc.WriteTo(make([]byte, maxDatagramSize+10), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.13:53")))
	if err == nil {
		t.Fatal("expected oversized datagram to be dropped when peer omitted Capsule-Protocol: ?1")
	}
}

func TestReadDatagramCapsuleScratchZeroAllocs(t *testing.T) {
	payload := bytes.Repeat([]byte{0x42}, 128) // >=63B exercises 2-byte length varint
	wire := AppendDatagramCapsule(nil, payload)
	// Warm the pool class first.
	warm := pool.GetBuffer(1 + len(payload))
	pool.PutBuffer(warm)

	var reader bytes.Reader
	var scratch [8]byte
	allocs := testing.AllocsPerRun(200, func() {
		reader.Reset(wire)
		raw, got, err := ReadDatagramCapsuleScratch(&reader, &scratch)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(payload) {
			t.Fatalf("len = %d, want %d", len(got), len(payload))
		}
		pool.PutBuffer(raw)
	})
	if allocs != 0 {
		t.Fatalf("ReadDatagramCapsuleScratch allocs = %v, want 0", allocs)
	}
}

type fakeStatusStream struct {
	http3.RequestStream
	called     atomic.Bool
	statusCode int
	status     string
	err        error
}

func (f *fakeStatusStream) ReadConnectStatus() (int, string, error) {
	f.called.Store(true)
	return f.statusCode, f.status, f.err
}

func (f *fakeStatusStream) ReadResponse() (*http.Response, error) {
	panic("unexpected ReadResponse call when ReadConnectStatus is available")
}

func TestTCPConnAwaitConnectResponseUsesFastPath(t *testing.T) {
	t.Run("200_OK", func(t *testing.T) {
		fs := &fakeStatusStream{statusCode: http.StatusOK, status: "200 OK"}
		tc := &tcpConn{RequestStream: fs}
		if err := tc.awaitConnectResponse(); err != nil {
			t.Fatalf("awaitConnectResponse: %v", err)
		}
		if !fs.called.Load() {
			t.Fatal("expected ReadConnectStatus to be called")
		}
	})

	t.Run("403_rejected", func(t *testing.T) {
		fs := &fakeStatusStream{statusCode: http.StatusForbidden, status: "403 Forbidden"}
		tc := &tcpConn{RequestStream: fs}
		err := tc.awaitConnectResponse()
		if err == nil || err.Error() != "masque: CONNECT rejected: 403 Forbidden" {
			t.Fatalf("err = %v, want CONNECT rejected: 403 Forbidden", err)
		}
	})

	t.Run("error_wraps_and_abandons_0rtt", func(t *testing.T) {
		c, err := NewClient("127.0.0.1:443", "masque.test", true, WithZeroRTT())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		slot := &h3ConnSlot{}
		c.active = slot
		fs := &fakeStatusStream{err: quic.Err0RTTRejected}
		tc := &tcpConn{RequestStream: fs, cli: c, slot: slot}
		got := tc.awaitConnectResponse()
		if !errors.Is(got, quic.Err0RTTRejected) {
			t.Fatalf("err = %v, want wrap of quic.Err0RTTRejected", got)
		}
		if got.Error() != "masque: read CONNECT response: "+quic.Err0RTTRejected.Error() {
			t.Fatalf("err string = %q", got.Error())
		}
		c.mu.Lock()
		stillZeroRTT := c.zeroRTT
		c.mu.Unlock()
		if stillZeroRTT {
			t.Fatal("expected 0-RTT disabled after Err0RTTRejected")
		}
	})
}

func TestMasqueTCPDialAndUDPShareH3Conn(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect && r.Proto == connectUDPProtocol {
			w.Header().Set("Capsule-Protocol", "?1")
			w.WriteHeader(http.StatusOK)
			str := w.(http3.HTTPStreamer).HTTPStream()
			pkt, err := str.ReceiveDatagram(r.Context())
			if err != nil {
				return
			}
			_ = str.SendDatagram(pkt)
			return
		}
		if r.Method == http.MethodConnect {
			w.Header().Set("Server", "masque-test")
			w.WriteHeader(http.StatusOK)
			str := w.(http3.HTTPStreamer).HTTPStream()
			_, _ = io.Copy(str, str)
			_ = str.Close()
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	})
	srv := &http3.Server{
		Handler:         handler,
		TLSConfig:       &utls.Config{Certificates: []utls.Certificate{selfSignedCert(t)}},
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{EnableDatagrams: true},
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(udpConn)
	t.Cleanup(func() {
		_ = srv.Close()
		_ = udpConn.Close()
	})

	for _, strict := range []bool{false, true} {
		name := "optimistic"
		if strict {
			name = "strict"
		}
		t.Run(name, func(t *testing.T) {
			var opts []Option
			if strict {
				opts = append(opts, WithStrictConnect())
			}
			c, err := NewClient(udpConn.LocalAddr().String(), "masque.test", true, opts...)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			conn, err := c.DialContext(ctx, "tcp", "example.com:443")
			if err != nil {
				t.Fatalf("DialContext: %v", err)
			}
			if _, err := conn.Write([]byte("echo-tcp")); err != nil {
				_ = conn.Close()
				t.Fatalf("Write: %v", err)
			}
			buf := make([]byte, 32)
			n, err := io.ReadFull(conn, buf[:len("echo-tcp")])
			_ = conn.Close()
			if err != nil || string(buf[:n]) != "echo-tcp" {
				t.Fatalf("TCP echo got %q, err=%v", string(buf[:n]), err)
			}

			// Verify CONNECT-UDP datagrams still work on the same H3 connection.
			pc, err := c.ListenPacket(ctx)
			if err != nil {
				t.Fatalf("ListenPacket: %v", err)
			}
			defer pc.Close()
			target := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.55:53"))
			if _, err := pc.WriteTo([]byte("echo-udp"), target); err != nil {
				t.Fatalf("UDP WriteTo: %v", err)
			}
			_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, _, err = pc.ReadFrom(buf)
			if err != nil || string(buf[:n]) != "echo-udp" {
				t.Fatalf("UDP echo got %q, err=%v", string(buf[:n]), err)
			}
		})
	}
}

func BenchmarkMasqueTCPDialAndRead(b *testing.B) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Server", "masque-bench")
		w.Header().Set("Date", "Sat, 02 Jan 2027 15:00:00 GMT")
		w.WriteHeader(http.StatusOK)
		str := w.(http3.HTTPStreamer).HTTPStream()
		_, _ = str.Write([]byte("ok"))
		_ = str.Close()
		str.CancelRead(0)
	})
	cert := selfSignedCert(b)
	srv := &http3.Server{
		Handler:         handler,
		TLSConfig:       &utls.Config{Certificates: []utls.Certificate{cert}},
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{EnableDatagrams: true, MaxIncomingStreams: 1024},
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		b.Fatal(err)
	}
	go srv.Serve(udpConn)
	b.Cleanup(func() {
		_ = srv.Close()
		_ = udpConn.Close()
	})

	c, err := NewClient(udpConn.LocalAddr().String(), "masque.test", true)
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()

	// Warm up the H3 connection.
	warm, err := c.DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		b.Fatal(err)
	}
	var buf [16]byte
	_, _ = io.ReadFull(warm, buf[:2])
	_ = warm.Close()

	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		conn, err := c.DialContext(ctx, "tcp", "example.com:443")
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(conn, buf[:2]); err != nil {
			_ = conn.Close()
			b.Fatal(err)
		}
		_ = conn.Close()
	}
}

type fakeConnectSenderStream struct {
	http3.RequestStream
	called    bool
	authority string
	header    http.Header
	err       error
}

func (f *fakeConnectSenderStream) SendConnectRequest(authority string, header http.Header) error {
	f.called = true
	f.authority = authority
	f.header = header
	return f.err
}

func (f *fakeConnectSenderStream) SendRequestHeader(*http.Request) error {
	panic("unexpected SendRequestHeader call when SendConnectRequest is available")
}

type nestedTestErr struct{ err error }

func (e *nestedTestErr) Error() string { return "http3: parsing frame failed: " + e.err.Error() }
func (e *nestedTestErr) Unwrap() error { return e.err }

func TestSendTCPConnectHeaderUsesFastPath(t *testing.T) {
	c, err := NewClient("127.0.0.1:443", "masque.test", true, WithBasicAuth("alice", "secret"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	fs := &fakeConnectSenderStream{}
	if err := c.sendTCPConnectHeader(fs, "example.com:443"); err != nil {
		t.Fatalf("sendTCPConnectHeader: %v", err)
	}
	if !fs.called {
		t.Fatal("expected SendConnectRequest to be called")
	}
	if fs.authority != "example.com:443" {
		t.Fatalf("authority = %q, want example.com:443", fs.authority)
	}
	if fs.header.Get("Proxy-Authorization") != c.connectHeader.Get("Proxy-Authorization") {
		t.Fatalf("Proxy-Authorization = %q, want %q",
			fs.header.Get("Proxy-Authorization"), c.connectHeader.Get("Proxy-Authorization"))
	}
}

func TestConnectReadErrorNestedUnwrapAndAttempt1Retire(t *testing.T) {
	t.Run("nested_unwrap_abandons_0rtt", func(t *testing.T) {
		c, err := NewClient("127.0.0.1:443", "masque.test", true, WithZeroRTT())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		slot := &h3ConnSlot{}
		c.active = slot
		fs := &fakeStatusStream{err: &nestedTestErr{err: quic.Err0RTTRejected}}
		tc := &tcpConn{RequestStream: fs, cli: c, slot: slot}
		got := tc.awaitConnectResponse()
		if !errors.Is(got, quic.Err0RTTRejected) {
			t.Fatalf("err = %v, want wrap of quic.Err0RTTRejected", got)
		}
		wantMsg := "masque: read CONNECT response: http3: parsing frame failed: " + quic.Err0RTTRejected.Error()
		if got.Error() != wantMsg {
			t.Fatalf("err string = %q, want %q", got.Error(), wantMsg)
		}
		c.mu.Lock()
		active := c.active
		stillZeroRTT := c.zeroRTT
		c.mu.Unlock()
		if active != nil || stillZeroRTT {
			t.Fatalf("after nested Err0RTTRejected: active=%v zeroRTT=%v, want nil false", active, stillZeroRTT)
		}
	})

	t.Run("attempt_1_retires_rejected_slot", func(t *testing.T) {
		c, err := NewClient("127.0.0.1:443", "masque.test", true)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()

		var underlayClosed atomic.Bool
		poisoned := &h3ConnSlot{
			closeUnderlay: func() { underlayClosed.Store(true) },
		}
		poisoned.refs.Store(1)
		c.mu.Lock()
		c.active = poisoned
		c.mu.Unlock()
		if c.abandonEarlyData(poisoned, &connectReadError{err: &nestedTestErr{err: quic.Err0RTTRejected}}) {
			t.Fatal("expected retry=false when zeroRTT is already disabled")
		}
		c.releaseSlot(poisoned)
		c.mu.Lock()
		active := c.active
		slotClosed := poisoned.closed
		_, stillDraining := c.draining[poisoned]
		c.mu.Unlock()
		if active != nil || !slotClosed || stillDraining || !underlayClosed.Load() {
			t.Fatalf("poisoned slot not retired/closed: active=%v closed=%v draining=%v underlayClosed=%v",
				active, slotClosed, stillDraining, underlayClosed.Load())
		}
	})
}
