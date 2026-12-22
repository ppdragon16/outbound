package grpc

import (
	"bytes"
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	proto "github.com/daeuniverse/outbound/pkg/gun_proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"
)

type mockTunClient struct {
	proto.GunService_TunClient
	recvCh   chan *proto.Hunk
	sendFn   func(*proto.Hunk) error
	ctx      context.Context
}

func (m *mockTunClient) Recv() (*proto.Hunk, error) {
	select {
	case h := <-m.recvCh:
		return h, nil
	case <-m.ctx.Done():
		return nil, m.ctx.Err()
	}
}

func (m *mockTunClient) Send(h *proto.Hunk) error {
	if m.sendFn != nil {
		return m.sendFn(h)
	}
	return nil
}

type mockTunServer struct {
	proto.GunService_TunServer
	recvCh chan *proto.Hunk
	sendFn func(*proto.Hunk) error
	ctx    context.Context
}

func (m *mockTunServer) Context() context.Context { return m.ctx }
func (m *mockTunServer) Recv() (*proto.Hunk, error) {
	select {
	case h := <-m.recvCh:
		return h, nil
	case <-m.ctx.Done():
		return nil, m.ctx.Err()
	}
}
func (m *mockTunServer) Send(h *proto.Hunk) error {
	if m.sendFn != nil {
		return m.sendFn(h)
	}
	return nil
}

func TestClientAndServerConnNoZeroReadAndNoDeadlineRace(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// ClientConn: two consecutive exact-fit hunks must never return (0, nil) on the second Read.
	tun := &mockTunClient{recvCh: make(chan *proto.Hunk, 2), ctx: ctx}
	tun.recvCh <- &proto.Hunk{Data: []byte("aaaa")}
	tun.recvCh <- &proto.Hunk{Data: []byte("bbbb")}

	cc := NewClientConn(tun, cancel)
	defer cc.Close()

	buf := make([]byte, 8)
	n1, err := cc.Read(buf)
	if err != nil || string(buf[:n1]) != "aaaa" {
		t.Fatalf("first Read = (%q, %v), want (%q, nil)", buf[:n1], err, "aaaa")
	}
	n2, err := cc.Read(buf)
	if err != nil || string(buf[:n2]) != "bbbb" {
		t.Fatalf("second Read = (%q, %v), want (%q, nil) (must not return 0, nil)", buf[:n2], err, "bbbb")
	}

	// Concurrent SetReadDeadline vs Read must not trigger a data race on ctxRead.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer func() { _ = cc.SetReadDeadline(time.Now().Add(-time.Second)) }()
		for i := 0; i < 20; i++ {
			_ = cc.SetReadDeadline(time.Now().Add(-time.Millisecond))
			_ = cc.SetReadDeadline(time.Time{})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			_, _ = cc.Read(buf)
		}
	}()
	wg.Wait()
}

func TestWriteTimeoutDoesNotRaceCallerBuffer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	release := make(chan struct{})
	seen := make(chan []byte, 1)
	tun := &mockTunClient{
		recvCh: make(chan *proto.Hunk),
		ctx:    ctx,
		sendFn: func(h *proto.Hunk) error {
			<-release
			seen <- append([]byte(nil), h.Data...)
			return nil
		},
	}
	cc := NewClientConn(tun, cancel)
	defer cc.Close()

	callerBuf := []byte("original-payload")
	_ = cc.SetWriteDeadline(time.Now().Add(15 * time.Millisecond))
	_, err := cc.Write(callerBuf)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Write err = %v, want os.ErrDeadlineExceeded", err)
	}
	// Mutate callerBuf immediately after Write returns, as net.Conn callers do.
	copy(callerBuf, "OVERWRITTEN!!!!!")
	close(release)

	got := <-seen
	if !bytes.Equal(got, []byte("original-payload")) {
		t.Fatalf("in-flight Send observed mutated caller buffer: %q", got)
	}
}

func TestServerConnZeroDeadlineAndNilPeerRemoteAddr(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tun := &mockTunServer{recvCh: make(chan *proto.Hunk, 1), ctx: ctx}
	sc := NewServerConn(tun, nil)
	defer sc.Close()

	// RemoteAddr with no peer in context must return nil, not panic.
	if addr := sc.RemoteAddr(); addr != nil {
		t.Fatalf("RemoteAddr = %v, want nil", addr)
	}

	// SetDeadline(time.Time{}) must CLEAR deadlines, not cancel ctxRead/ctxWrite.
	if err := sc.SetDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := sc.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	tun.recvCh <- &proto.Hunk{Data: []byte("alive")}
	buf := make([]byte, 16)
	n, err := sc.Read(buf)
	if err != nil || string(buf[:n]) != "alive" {
		t.Fatalf("Read after SetDeadline(zero) = (%q, %v), want (%q, nil)", buf[:n], err, "alive")
	}
	if _, err := sc.Write([]byte("ping")); err != nil {
		t.Fatalf("Write after SetDeadline(zero) failed: %v", err)
	}
}

func TestCleanGlobalClientConnectionCacheClosesConns(t *testing.T) {
	cc, err := grpc.NewClient("passthrough:///127.0.0.1:1", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	globalCCAccess.Lock()
	if globalCCMap == nil {
		globalCCMap = make(map[grpcCCCacheKey]*clientConnMeta)
	}
	globalCCMap[grpcCCCacheKey{address: "test-clean-cache"}] = &clientConnMeta{cc: cc}
	globalCCAccess.Unlock()

	CleanGlobalClientConnectionCache()

	if state := cc.GetState(); state != connectivity.Shutdown {
		t.Fatalf("evicted grpc.ClientConn state = %v, want Shutdown", state)
	}
}
