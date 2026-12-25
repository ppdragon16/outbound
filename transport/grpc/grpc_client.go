package grpc

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pkg/cert"
	proto "github.com/daeuniverse/outbound/pkg/gun_proto"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
)

// https://github.com/v2fly/v2ray-core/blob/v5.0.6/transport/internet/grpc/dial.go
type clientConnMeta struct {
	cc     *grpc.ClientConn
	owners map[*Dialer]uint64 // max disconnectGen for which each Dialer owns this entry
}

type grpcCCCacheKey struct {
	dialer        any
	address       string
	serverName    string
	allowInsecure bool
	userAgent     string
}

var (
	globalCCMap    map[grpcCCCacheKey]*clientConnMeta
	globalCCAccess sync.Mutex
)

func CleanGlobalClientConnectionCache() {
	globalCCAccess.Lock()
	old := globalCCMap
	globalCCMap = make(map[grpcCCCacheKey]*clientConnMeta)
	globalCCAccess.Unlock()
	for _, meta := range old {
		if meta != nil && meta.cc != nil {
			_ = meta.cc.Close()
		}
	}
}

type ccCanceller func()

type ClientConn struct {
	tun       proto.GunService_TunClient
	closer    context.CancelFunc
	muReading sync.Mutex // muReading protects reading
	muWriting sync.Mutex // muWriting protects writing
	muRecv    sync.Mutex // muRecv protects recv
	muSend    sync.Mutex // muSend protects send
	buf       []byte
	offset    int

	recvOnce sync.Once
	recvCh   chan RecvResp

	sendOnce   sync.Once
	sendReqCh  chan grpcSendReq
	sendClosed chan struct{}
	sendDone   chan error

	deadlineMu    sync.Mutex
	readDeadline  *time.Timer
	writeDeadline *time.Timer

	ctxRead     context.Context
	cancelRead  func()
	ctxWrite    context.Context
	cancelWrite func()
	ctx         context.Context
	cancel      func()
}

func NewClientConn(tun proto.GunService_TunClient, closer context.CancelFunc) *ClientConn {
	ctx, cancel := context.WithCancel(context.Background())
	ctxRead, cancelRead := context.WithCancel(context.Background())
	ctxWrite, cancelWrite := context.WithCancel(context.Background())
	return &ClientConn{
		tun:         tun,
		closer:      closer,
		ctx:         ctx,
		cancel:      cancel,
		ctxRead:     ctxRead,
		cancelRead:  cancelRead,
		ctxWrite:    ctxWrite,
		cancelWrite: cancelWrite,
	}
}

type RecvResp struct {
	hunk *proto.Hunk
	err  error
}

type grpcSendReq struct {
	payload []byte
	done    chan error
}

func (c *ClientConn) readCtx() context.Context {
	c.deadlineMu.Lock()
	ctx := c.ctxRead
	c.deadlineMu.Unlock()
	return ctx
}

func (c *ClientConn) writeCtx() context.Context {
	c.deadlineMu.Lock()
	ctx := c.ctxWrite
	c.deadlineMu.Unlock()
	return ctx
}

func (c *ClientConn) ensureSendLoop() {
	c.sendOnce.Do(func() {
		c.sendReqCh = make(chan grpcSendReq)
		c.sendClosed = make(chan struct{})
		c.sendDone = make(chan error, 1)
		go func() {
			defer close(c.sendClosed)
			var hunk proto.Hunk
			for {
				select {
				case <-c.ctx.Done():
					return
				case req := <-c.sendReqCh:
					hunk.Data = req.payload
					c.muSend.Lock()
					e := c.tun.Send(&hunk)
					c.muSend.Unlock()
					hunk.Data = nil
					pool.PutBuffer(req.payload)
					req.done <- e
					if e != nil {
						return
					}
				}
			}
		}()
	})
}

func (c *ClientConn) ensureRecvLoop() {
	c.recvOnce.Do(func() {
		c.recvCh = make(chan RecvResp)
		go func() {
			defer close(c.recvCh)
			for {
				c.muRecv.Lock()
				recv, e := c.tun.Recv()
				c.muRecv.Unlock()
				select {
				case c.recvCh <- RecvResp{hunk: recv, err: e}:
				case <-c.ctx.Done():
					return
				}
				if e != nil {
					return
				}
			}
		}()
	})
}

func (c *ClientConn) Read(p []byte) (n int, err error) {
	ctxRead := c.readCtx()
	select {
	case <-ctxRead.Done():
		return 0, os.ErrDeadlineExceeded
	case <-c.ctx.Done():
		return 0, io.EOF
	default:
	}

	c.muReading.Lock()
	defer c.muReading.Unlock()
	if c.ctx.Err() != nil {
		return 0, io.EOF
	}
	if c.buf != nil {
		n = copy(p, c.buf[c.offset:])
		c.offset += n
		if c.offset == len(c.buf) {
			pool.PutBuffer(c.buf)
			c.buf = nil
		}
		return n, nil
	}
	c.ensureRecvLoop()
	for {
		select {
		case <-ctxRead.Done():
			return 0, os.ErrDeadlineExceeded
		case <-c.ctx.Done():
			return 0, io.EOF
		case recvResp, ok := <-c.recvCh:
			if !ok {
				return 0, io.EOF
			}
			err = recvResp.err
			if err != nil {
				if code := status.Code(err); code == codes.Unavailable || code == codes.OutOfRange {
					err = io.EOF
				}
				return 0, err
			}
			if recvResp.hunk == nil || len(recvResp.hunk.Data) == 0 {
				if len(p) == 0 {
					return 0, nil
				}
				continue
			}
			n = copy(p, recvResp.hunk.Data)
			if rem := len(recvResp.hunk.Data) - n; rem > 0 {
				if c.ctx.Err() == nil {
					c.buf = pool.GetBuffer(rem)
					copy(c.buf, recvResp.hunk.Data[n:])
					c.offset = 0
				}
			}
			return n, nil
		}
	}
}

func (c *ClientConn) Write(p []byte) (n int, err error) {
	ctxWrite := c.writeCtx()
	select {
	case <-ctxWrite.Done():
		return 0, os.ErrDeadlineExceeded
	case <-c.ctx.Done():
		return 0, io.EOF
	default:
	}

	c.muWriting.Lock()
	defer c.muWriting.Unlock()
	if c.ctx.Err() != nil {
		return 0, io.EOF
	}
	if ctxWrite.Err() != nil {
		return 0, os.ErrDeadlineExceeded
	}
	c.ensureSendLoop()
	// Copy p into a pooled buffer owned by the persistent send loop so returning
	// early on a concurrent SetWriteDeadline never lets the caller mutate p while
	// Send reads it.
	payload := pool.GetBuffer(len(p))
	copy(payload, p)
	done := c.sendDone
	select {
	case c.sendReqCh <- grpcSendReq{payload: payload, done: done}:
	case <-ctxWrite.Done():
		pool.PutBuffer(payload)
		return 0, os.ErrDeadlineExceeded
	case <-c.sendClosed:
		pool.PutBuffer(payload)
		return 0, io.EOF
	case <-c.ctx.Done():
		pool.PutBuffer(payload)
		return 0, io.EOF
	}
	select {
	case <-ctxWrite.Done():
		// Previous send still owns done; allocate a fresh channel for the next Write.
		c.sendDone = make(chan error, 1)
		return 0, os.ErrDeadlineExceeded
	case <-c.ctx.Done():
		return 0, io.EOF
	case err = <-done:
		if err != nil {
			if code := status.Code(err); code == codes.Unavailable || code == codes.OutOfRange {
				err = io.EOF
			}
			return 0, err
		}
		return len(p), nil
	}
}

func (c *ClientConn) Close() error {
	// Cancel c.ctx BEFORE acquiring deadlineMu so any concurrent Set*Deadline
	// observes c.ctx.Err() != nil and cannot arm a new timer after cleanup.
	select {
	case <-c.ctx.Done():
	default:
		c.cancel()
	}
	c.deadlineMu.Lock()
	if c.readDeadline != nil {
		c.readDeadline.Stop()
		c.readDeadline = nil
	}
	if c.writeDeadline != nil {
		c.writeDeadline.Stop()
		c.writeDeadline = nil
	}
	c.deadlineMu.Unlock()
	c.closer()
	c.muReading.Lock()
	if c.buf != nil {
		pool.PutBuffer(c.buf)
		c.buf = nil
	}
	c.muReading.Unlock()
	return nil
}
func (c *ClientConn) CloseWrite() error {
	c.muSend.Lock()
	defer c.muSend.Unlock()
	return c.tun.CloseSend()
}

// setDeadlineLocked updates one direction while preserving the context used by
// pending I/O. Only an expired context needs replacing. Caller holds deadlineMu.
func (c *ClientConn) setDeadlineLocked(slot **time.Timer, ctx *context.Context, cancel *func(), t time.Time) {
	if *slot != nil {
		(*slot).Stop()
		*slot = nil
	}
	if c.ctx.Err() != nil {
		return
	}
	if !t.IsZero() && !t.After(time.Now()) {
		(*cancel)()
		return
	}
	if (*ctx).Err() != nil {
		*ctx, *cancel = context.WithCancel(context.Background())
	}
	if t.IsZero() {
		return
	}
	cancelDeadline := *cancel
	var timer *time.Timer
	timer = time.AfterFunc(time.Until(t), func() {
		c.deadlineMu.Lock()
		defer c.deadlineMu.Unlock()
		// Stop does not wait for a callback already blocked on deadlineMu.
		// The slot identity prevents that old epoch from cancelling new I/O.
		if *slot == timer {
			cancelDeadline()
		}
	})
	*slot = timer
}

func (c *ClientConn) SetDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.setDeadlineLocked(&c.readDeadline, &c.ctxRead, &c.cancelRead, t)
	c.setDeadlineLocked(&c.writeDeadline, &c.ctxWrite, &c.cancelWrite, t)
	return nil
}

func (c *ClientConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.setDeadlineLocked(&c.readDeadline, &c.ctxRead, &c.cancelRead, t)
	return nil
}

func (c *ClientConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.setDeadlineLocked(&c.writeDeadline, &c.ctxWrite, &c.cancelWrite, t)
	return nil
}

func (c *ClientConn) LocalAddr() net.Addr {
	return nil
}

func (c *ClientConn) RemoteAddr() net.Addr {
	return nil
}

type Dialer struct {
	protocol.StatelessDialer
	ServiceName   string
	ServerName    string
	AllowInsecure bool
	// UserAgent keeps the gRPC layer's UA consistent with the impersonated TLS
	// fingerprint; empty leaves gRPC's own default in place.
	UserAgent string

	mu            sync.Mutex
	cachedKeys    map[grpcCCCacheKey]struct{}
	disconnectGen uint64
}

func (d *Dialer) Disconnect() error {
	d.mu.Lock()
	oldGen := d.disconnectGen
	d.disconnectGen++
	keys := d.cachedKeys
	d.cachedKeys = nil
	d.mu.Unlock()

	var toClose []*grpc.ClientConn
	if len(keys) > 0 {
		globalCCAccess.Lock()
		for key := range keys {
			meta, ok := globalCCMap[key]
			if !ok || meta == nil {
				continue
			}
			if ownerGen, owned := meta.owners[d]; owned && ownerGen <= oldGen {
				delete(meta.owners, d)
				if len(meta.owners) == 0 {
					delete(globalCCMap, key)
					if meta.cc != nil {
						toClose = append(toClose, meta.cc)
					}
				}
			}
		}
		globalCCAccess.Unlock()
	}
	for _, cc := range toClose {
		_ = cc.Close()
	}
	if d.ParentDialer != nil {
		return d.StatelessDialer.Disconnect()
	}
	return nil
}

func (d *Dialer) releaseOwnedKey(key grpcCCCacheKey, expectedMeta *clientConnMeta, gen uint64) {
	var cc *grpc.ClientConn
	globalCCAccess.Lock()
	if meta, ok := globalCCMap[key]; ok && meta == expectedMeta && meta != nil {
		if ownerGen, owned := meta.owners[d]; owned && ownerGen <= gen {
			delete(meta.owners, d)
			if len(meta.owners) == 0 {
				delete(globalCCMap, key)
				cc = meta.cc
			}
		}
	}
	globalCCAccess.Unlock()
	if cc != nil {
		_ = cc.Close()
	}
}

// grpcStreamSetupTimeout bounds how long DialContext waits for the tun stream to
// be established. A variable so tests can shrink it.
var grpcStreamSetupTimeout = netproxy.DialTimeout

// tunWithinSetupBudget establishes the tun stream within grpcStreamSetupTimeout.
//
// The stream *is* the tunnel, so it must outlive the dial: its context cannot
// carry the dial budget (cancelling it when the dial finishes would kill the
// tunnel), and a server that accepts the transport but never answers the stream
// setup would otherwise hang the dial forever. Race the creation against the
// budget instead and cancel the stream context on expiry, which aborts the RPC.
func tunWithinSetupBudget(streamCtx context.Context, streamCloser context.CancelFunc, newStream func(context.Context) (proto.GunService_TunClient, error)) (proto.GunService_TunClient, error) {
	return tunWithinSetupBudgetCtx(context.Background(), streamCtx, streamCloser, newStream)
}

func tunWithinSetupBudgetCtx(dialCtx, streamCtx context.Context, streamCloser context.CancelFunc, newStream func(context.Context) (proto.GunService_TunClient, error)) (proto.GunService_TunClient, error) {
	type result struct {
		tun proto.GunService_TunClient
		err error
	}
	// Buffered: the goroutine always finishes, even when the timer wins.
	ch := make(chan result, 1)
	go func() {
		tun, err := newStream(streamCtx)
		ch <- result{tun, err}
	}()

	timer := time.NewTimer(grpcStreamSetupTimeout)
	defer timer.Stop()
	select {
	case r := <-ch:
		if r.err != nil {
			streamCloser()
			return nil, r.err
		}
		return r.tun, nil
	case <-dialCtx.Done():
		streamCloser()
		return nil, dialCtx.Err()
	case <-timer.C:
		// Aborts the in-flight setup; the goroutine reports into the buffered
		// channel and exits.
		streamCloser()
		return nil, fmt.Errorf("grpc tun stream setup timed out after %v", grpcStreamSetupTimeout)
	}
}

func (d *Dialer) DialContext(ctx context.Context, network string, address string) (net.Conn, error) {
	switch network {
	case "tcp":
		d.mu.Lock()
		gen := d.disconnectGen
		d.mu.Unlock()

		meta, cancel, closeOnStreamEnd, cachedKey, hasCachedKey, err := getGrpcClientConnForOwner(ctx, d, gen, d.ParentDialer, d.ServerName, address, d.AllowInsecure, d.UserAgent)
		if err != nil {
			cancel()
			return nil, err
		}
		if hasCachedKey {
			d.mu.Lock()
			if d.disconnectGen != gen {
				d.mu.Unlock()
				d.releaseOwnedKey(cachedKey, meta, gen)
				return nil, net.ErrClosed
			}
			if d.cachedKeys == nil {
				d.cachedKeys = make(map[grpcCCCacheKey]struct{})
			}
			d.cachedKeys[cachedKey] = struct{}{}
			d.mu.Unlock()
		}
		client := proto.NewGunServiceClient(meta.cc)

		clientX := client.(proto.GunServiceClientX)
		serviceName := d.ServiceName
		if serviceName == "" {
			serviceName = "GunService"
		}
		// ctx is the lifetime of the tun; the setup wait is bounded separately.
		ctxStream, cancelStream := context.WithCancel(context.Background())
		streamCloser := cancelStream
		if closeOnStreamEnd != nil {
			var closeOnce sync.Once
			streamCloser = func() {
				cancelStream()
				closeOnce.Do(closeOnStreamEnd)
			}
		}
		tun, err := tunWithinSetupBudgetCtx(ctx, ctxStream, streamCloser, func(streamCtx context.Context) (proto.GunService_TunClient, error) {
			return clientX.TunCustomName(streamCtx, serviceName)
		})
		if err != nil {
			return nil, err
		}
		return NewClientConn(tun, streamCloser), nil
	case "udp":
		return nil, fmt.Errorf("%w: grpc+udp", netproxy.UnsupportedTunnelTypeError)
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func (d *Dialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	return nil, fmt.Errorf("%w: grpc+udp", netproxy.UnsupportedTunnelTypeError)
}

func comparableDialerKey(d netproxy.Dialer) (any, bool) {
	if d == nil {
		return nil, true
	}
	// reflect.Value.Comparable recursively checks dynamic comparability
	// (including interface fields inside structs), avoiding runtime panics
	// on map lookup and preventing distinct closures from colliding on %p.
	if reflect.ValueOf(d).Comparable() {
		return d, true
	}
	return nil, false
}

func grpcCCKey(dialer netproxy.Dialer, address, serverName string, allowInsecure bool, userAgent string) (grpcCCCacheKey, bool) {
	dk, ok := comparableDialerKey(dialer)
	if !ok {
		return grpcCCCacheKey{}, false
	}
	return grpcCCCacheKey{
		dialer:        dk,
		address:       address,
		serverName:    serverName,
		allowInsecure: allowInsecure,
		userAgent:     userAgent,
	}, true
}

func getGrpcClientConn(ctx context.Context, dialer netproxy.Dialer, serverName string, address string, allowInsecure bool, userAgent string) (*clientConnMeta, ccCanceller, func(), error) {
	meta, cancel, closeOnEnd, _, _, err := getGrpcClientConnForOwner(ctx, nil, 0, dialer, serverName, address, allowInsecure, userAgent)
	return meta, cancel, closeOnEnd, err
}

func addMetaOwnerLocked(meta *clientConnMeta, owner *Dialer, ownerGen uint64) {
	if owner == nil || meta == nil {
		return
	}
	if meta.owners == nil {
		meta.owners = make(map[*Dialer]uint64)
	}
	if prev, ok := meta.owners[owner]; !ok || ownerGen > prev {
		meta.owners[owner] = ownerGen
	}
}

func getGrpcClientConnForOwner(ctx context.Context, owner *Dialer, ownerGen uint64, dialer netproxy.Dialer, serverName string, address string, allowInsecure bool, userAgent string) (*clientConnMeta, ccCanceller, func(), grpcCCCacheKey, bool, error) {
	key, cacheable := grpcCCKey(dialer, address, serverName, allowInsecure, userAgent)
	if cacheable {
		// Check globalCCMap BEFORE loading certificates or allocating TLS credentials.
		globalCCAccess.Lock()
		if globalCCMap == nil {
			globalCCMap = make(map[grpcCCCacheKey]*clientConnMeta)
		}
		if cached, found := globalCCMap[key]; found && cached.cc.GetState() != connectivity.Shutdown {
			addMetaOwnerLocked(cached, owner, ownerGen)
			globalCCAccess.Unlock()
			// Cache hits return a no-op canceller: the shared ClientConn must
			// outlive any single borrower.
			return cached, func() {}, nil, key, true, nil
		}
		globalCCAccess.Unlock()
	}

	roots, err := cert.GetSystemCertPool()
	if err != nil {
		return nil, func() {}, nil, grpcCCCacheKey{}, false, fmt.Errorf("failed to get system certificate pool: %w", err)
	}
	certOption := grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{ServerName: serverName, RootCAs: roots, InsecureSkipVerify: allowInsecure}))

	// Fresh-dial canceller: close the conn only while this dial still owns
	// the cache entry (or never published it, e.g. DialContext failed). A
	// conn that another dialer adopted from the cache is no longer ours to
	// close -- and a stale canceller must not dereference a deleted entry.
	var meta *clientConnMeta
	canceller := func() {
		if !cacheable {
			if meta != nil && meta.cc != nil {
				_ = meta.cc.Close()
			}
			return
		}
		globalCCAccess.Lock()
		defer globalCCAccess.Unlock()
		if current, ok := globalCCMap[key]; ok && current == meta {
			current.cc.Close()
			delete(globalCCMap, key)
		}
	}

	meta = &clientConnMeta{
		cc: nil,
	}
	opts := []grpc.DialOption{
		certOption,
		grpc.WithContextDialer(func(ctxGrpc context.Context, s string) (net.Conn, error) {
			return dialer.DialContext(ctxGrpc, "tcp", s)
		}), grpc.WithConnectParams(grpc.ConnectParams{
			Backoff: backoff.Config{
				BaseDelay:  500 * time.Millisecond,
				Multiplier: 1.5,
				Jitter:     0.2,
				MaxDelay:   19 * time.Second,
			},
			MinConnectTimeout: 5 * time.Second,
		}), grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                30 * time.Second,
			Timeout:             10 * time.Second,
			PermitWithoutStream: true,
		}),
	}
	// Only override gRPC's own UA when a fingerprint-consistent one was
	// derived; an empty WithUserAgent would blank the header entirely.
	if userAgent != "" {
		opts = append(opts, grpc.WithUserAgent(userAgent))
	}
	meta.cc, err = grpc.DialContext(ctx, address, opts...)
	if err != nil {
		return nil, canceller, nil, grpcCCCacheKey{}, false, err
	}
	if !cacheable {
		return meta, canceller, func() { _ = meta.cc.Close() }, grpcCCCacheKey{}, false, nil
	}
	globalCCAccess.Lock()
	if existing, found := globalCCMap[key]; found && existing.cc.GetState() != connectivity.Shutdown {
		addMetaOwnerLocked(existing, owner, ownerGen)
		globalCCAccess.Unlock()
		_ = meta.cc.Close()
		return existing, func() {}, nil, key, true, nil
	}
	addMetaOwnerLocked(meta, owner, ownerGen)
	globalCCMap[key] = meta
	globalCCAccess.Unlock()
	return meta, canceller, nil, key, true, err
}
