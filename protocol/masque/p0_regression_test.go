package masque

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/http3"
)

type mockDatagramStream struct {
	http3.RequestStream

	ctx      context.Context
	recvFn   func(ctx context.Context) ([]byte, error)
	sendFn   func(b []byte) error
	canceled atomic.Bool
}

func (m *mockDatagramStream) Context() context.Context {
	if m.ctx != nil {
		return m.ctx
	}
	return context.Background()
}

func (m *mockDatagramStream) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return m.recvFn(ctx)
}

func (m *mockDatagramStream) SendDatagram(b []byte) error {
	if m.sendFn != nil {
		return m.sendFn(b)
	}
	return nil
}

func (m *mockDatagramStream) CancelRead(quic.StreamErrorCode)  { m.canceled.Store(true) }
func (m *mockDatagramStream) CancelWrite(quic.StreamErrorCode) { m.canceled.Store(true) }

type countingReleaser struct{ released *atomic.Int64 }

func (r countingReleaser) ReleaseDatagram([]byte) { r.released.Add(1) }

func TestPacketConnCloseConcurrentWithFlowReadLoopNoPanicAndReleasesBuffers(t *testing.T) {
	target := netip.MustParseAddrPort("1.1.1.1:53")
	for iter := 0; iter < 50; iter++ {
		ctx, cancel := context.WithCancel(context.Background())
		pc := &packetConn{
			ctx:    ctx,
			cancel: cancel,
			flows:  make(map[netip.AddrPort]*udpFlow),
			readCh: make(chan datagramMsg, 8),
		}

		var emitted atomic.Int64
		var released atomic.Int64
		str := &mockDatagramStream{
			recvFn: func(ctx context.Context) ([]byte, error) {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				default:
				}
				emitted.Add(1)
				return []byte{0x00, 'p', 'k', 't'}, nil
			},
		}
		flow := &udpFlow{
			target:   target,
			udpAddr:  net.UDPAddrFromAddrPort(target),
			str:      str,
			releaser: countingReleaser{released: &released},
		}

		pc.mu.Lock()
		pc.flows[target] = flow
		pc.flowWG.Add(1)
		pc.mu.Unlock()
		go pc.flowReadLoop(flow)

		// Also run a concurrent reader to exercise Close waking read().
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			buf := make([]byte, 32)
			for {
				if _, _, err := pc.ReadFromAddrPort(buf); err != nil {
					return
				}
			}
		}()

		time.Sleep(time.Millisecond)
		if err := pc.Close(); err != nil {
			t.Fatalf("iter %d: Close: %v", iter, err)
		}
		<-readDone

		if gotE, gotR := emitted.Load(), released.Load(); gotE != gotR {
			t.Fatalf("iter %d: buffer leak/double-release: emitted=%d released=%d", iter, gotE, gotR)
		}
	}
}

func TestFlowReadLoopNilReleaseDoesNotPanic(t *testing.T) {
	target := netip.MustParseAddrPort("8.8.8.8:53")
	ctx, cancel := context.WithCancel(context.Background())
	pc := &packetConn{
		ctx:    ctx,
		cancel: cancel,
		flows:  make(map[netip.AddrPort]*udpFlow),
		readCh: make(chan datagramMsg, 1),
	}

	// Sequence: unknown context id -> empty payload -> valid payload (while readCh is full & ctx cancels) -> malformed varint
	packets := [][]byte{
		{0x01, 'x'}, // unknown context id (drops via releaseBuf)
		{0x00},      // empty payload (drops via releaseBuf)
		{0xC0},      // truncated 8-byte varint (parse error -> releaseBuf + dropFlow)
	}
	var idx atomic.Int32
	str := &mockDatagramStream{
		recvFn: func(ctx context.Context) ([]byte, error) {
			i := int(idx.Add(1) - 1)
			if i < len(packets) {
				return packets[i], nil
			}
			return nil, context.Canceled
		},
	}
	flow := &udpFlow{
		target:   target,
		udpAddr:  net.UDPAddrFromAddrPort(target),
		str:      str,
		releaser: nil, // explicitly nil as when stream does not implement ReleaseDatagram
	}

	pc.mu.Lock()
	pc.flows[target] = flow
	pc.flowWG.Add(1)
	pc.mu.Unlock()

	// Must not panic on any of the three release paths.
	pc.flowReadLoop(flow)
	_ = pc.Close()

	// Also test the ctx.Done() select branch with nil release when readCh is full.
	ctx2, cancel2 := context.WithCancel(context.Background())
	pc2 := &packetConn{
		ctx:    ctx2,
		cancel: cancel2,
		flows:  make(map[netip.AddrPort]*udpFlow),
		readCh: make(chan datagramMsg), // unbuffered, no reader
	}
	entered := make(chan struct{})
	str2 := &mockDatagramStream{
		recvFn: func(ctx context.Context) ([]byte, error) {
			select {
			case <-entered:
				<-ctx.Done()
				return nil, ctx.Err()
			default:
				close(entered)
				return []byte{0x00, 'o', 'k'}, nil
			}
		},
	}
	flow2 := &udpFlow{
		target:   target,
		udpAddr:  net.UDPAddrFromAddrPort(target),
		str:      str2,
		releaser: nil,
	}
	pc2.mu.Lock()
	pc2.flows[target] = flow2
	pc2.flowWG.Add(1)
	pc2.mu.Unlock()
	go pc2.flowReadLoop(flow2)
	<-entered
	time.Sleep(10 * time.Millisecond)
	_ = pc2.Close()
}

func TestWriteToAddrPortTimeoutNoDataRaceOrStaleResult(t *testing.T) {
	target := netip.MustParseAddrPort("1.1.1.1:53")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	firstErr := errors.New("stale-abandoned-error")

	var callNum atomic.Int32
	str := &mockDatagramStream{
		recvFn: func(ctx context.Context) ([]byte, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
		sendFn: func(b []byte) error {
			if callNum.Add(1) == 1 {
				close(firstStarted)
				<-releaseFirst
				// Read b after timeout to catch any data race with pc.wbuf reuse/nil.
				_ = len(b)
				return firstErr
			}
			return nil
		},
	}

	pc := &packetConn{
		ctx:    ctx,
		cancel: cancel,
		flows:  make(map[netip.AddrPort]*udpFlow),
		readCh: make(chan datagramMsg, 4),
	}
	flow1 := &udpFlow{target: target, udpAddr: net.UDPAddrFromAddrPort(target), str: str}
	pc.flows[target] = flow1

	_ = pc.SetWriteDeadline(time.Now().Add(25 * time.Millisecond))
	_, err := pc.WriteToAddrPort([]byte("slow-first"), target)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("first WriteToAddrPort err = %v, want os.ErrDeadlineExceeded", err)
	}
	<-firstStarted

	// Reinstall a flow (since timeout dropped flow1) and release the abandoned goroutine.
	flow2 := &udpFlow{target: target, udpAddr: net.UDPAddrFromAddrPort(target), str: str}
	pc.mu.Lock()
	pc.flows[target] = flow2
	pc.mu.Unlock()
	close(releaseFirst)
	time.Sleep(15 * time.Millisecond)

	// Next write with a generous deadline must NOT receive firstErr.
	_ = pc.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if n, err := pc.WriteToAddrPort([]byte("second-ok"), target); err != nil || n != len("second-ok") {
		t.Fatalf("second WriteToAddrPort = (%d, %v), want (%d, nil)", n, err, len("second-ok"))
	}
}

func TestPacketConnCloseDoesNotBlockOnStuckWriter(t *testing.T) {
	target := netip.MustParseAddrPort("1.1.1.1:53")
	ctx, cancel := context.WithCancel(context.Background())

	sendStarted := make(chan struct{})
	releaseSend := make(chan struct{})
	defer close(releaseSend)

	str := &mockDatagramStream{
		recvFn: func(ctx context.Context) ([]byte, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
		sendFn: func(b []byte) error {
			close(sendStarted)
			<-releaseSend
			return nil
		},
	}

	pc := &packetConn{
		ctx:    ctx,
		cancel: cancel,
		flows:  make(map[netip.AddrPort]*udpFlow),
		readCh: make(chan datagramMsg, 4),
	}
	pc.flows[target] = &udpFlow{target: target, udpAddr: net.UDPAddrFromAddrPort(target), str: str}

	// Non-zero Unix epoch (0, 0) must be treated as an expired deadline, not unset.
	_ = pc.SetWriteDeadline(time.Unix(0, 0))
	if _, err := pc.WriteToAddrPort([]byte("epoch"), target); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("WriteToAddrPort with time.Unix(0,0) err = %v, want os.ErrDeadlineExceeded", err)
	}

	// Trigger the persistent writer goroutine and leave SendDatagram blocked.
	_ = pc.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := pc.WriteToAddrPort([]byte("stuck"), target); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("WriteToAddrPort err = %v, want os.ErrDeadlineExceeded", err)
	}
	<-sendStarted

	// Close must return immediately without waiting for the blocked SendDatagram.
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- pc.Close()
	}()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("packetConn.Close blocked waiting on persistent writer SendDatagram")
	}
}

type trackingPacketConn struct {
	net.PacketConn
	closed atomic.Bool
	once   sync.Once
}

func (c *trackingPacketConn) Close() error {
	var err error
	c.once.Do(func() {
		c.closed.Store(true)
		err = c.PacketConn.Close()
	})
	return err
}

func TestClientCloseReleasesCustomPacketConnUnderlay(t *testing.T) {
	proxyAddr := startH3Proxy(t)
	var tracked *trackingPacketConn
	client, err := NewClient(proxyAddr, "masque.test", true, WithPacketConnDialer(func(ctx context.Context, addr string) (net.PacketConn, error) {
		raw, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			return nil, err
		}
		tracked = &trackingPacketConn{PacketConn: raw}
		return tracked, nil
	}))
	if err != nil {
		t.Fatal(err)
	}

	conn, err := client.DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	_ = conn.Close()

	if tracked == nil {
		t.Fatal("custom PacketConn dialer was not invoked")
	}
	if err := client.Close(); err != nil {
		t.Fatalf("client.Close: %v", err)
	}
	if !tracked.closed.Load() {
		t.Fatal("client.Close did not close the custom PacketConn underlay")
	}
}

func TestPacketConnExpiredReadDeadlineNotBypassedByFastPath(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	target := netip.MustParseAddrPort("1.1.1.1:53")
	pc := &packetConn{
		ctx:    ctx,
		cancel: cancel,
		flows:  make(map[netip.AddrPort]*udpFlow),
		readCh: make(chan datagramMsg, 2),
	}
	pc.readCh <- datagramMsg{
		payload: []byte("queued"),
		addr:    net.UDPAddrFromAddrPort(target),
	}

	// Past deadline must return os.ErrDeadlineExceeded even when readCh has data.
	_ = pc.SetReadDeadline(time.Now().Add(-time.Millisecond))
	buf := make([]byte, 64)
	if _, _, err := pc.ReadFromAddrPort(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ReadFromAddrPort with expired deadline err = %v, want os.ErrDeadlineExceeded", err)
	}

	// Clearing the deadline must deliver the still-queued datagram via the fast path.
	_ = pc.SetReadDeadline(time.Time{})
	n, addr, err := pc.ReadFromAddrPort(buf)
	if err != nil || string(buf[:n]) != "queued" || addr != target {
		t.Fatalf("ReadFromAddrPort after clearing deadline = (%q, %v, %v), want (\"queued\", %v, nil)",
			string(buf[:n]), addr, err, target)
	}
}

func TestWriteToAddrPortExpiredDeadlineSkipsSendAndKeepsFlow(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	target := netip.MustParseAddrPort("1.1.1.1:53")
	var sendCalls atomic.Int32
	str := &mockDatagramStream{
		sendFn: func(b []byte) error {
			sendCalls.Add(1)
			return nil
		},
	}

	pc := &packetConn{
		ctx:    ctx,
		cancel: cancel,
		flows:  make(map[netip.AddrPort]*udpFlow),
		readCh: make(chan datagramMsg, 2),
	}
	flow := &udpFlow{target: target, udpAddr: net.UDPAddrFromAddrPort(target), str: str}
	pc.flows[target] = flow

	// An already-expired write deadline must fail immediately without invoking
	// SendDatagram, spawning a deadline goroutine, or dropping the flow.
	_ = pc.SetWriteDeadline(time.Now().Add(-time.Millisecond))
	if n, err := pc.WriteToAddrPort([]byte("expired"), target); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("WriteToAddrPort with expired deadline = (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
	}
	if got := sendCalls.Load(); got != 0 {
		t.Fatalf("SendDatagram called %d times on expired deadline, want 0", got)
	}
	if str.canceled.Load() {
		t.Fatal("expired write deadline unexpectedly canceled/dropped the existing flow")
	}

	// Clearing the deadline must reuse the intact flow and succeed.
	_ = pc.SetWriteDeadline(time.Time{})
	if n, err := pc.WriteToAddrPort([]byte("ok"), target); err != nil || n != 2 {
		t.Fatalf("WriteToAddrPort after clearing deadline = (%d, %v), want (2, nil)", n, err)
	}
	if got := sendCalls.Load(); got != 1 {
		t.Fatalf("SendDatagram called %d times after clearing deadline, want 1", got)
	}
}
