package grpc

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"reflect"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pkg/cert"
	proto "github.com/daeuniverse/outbound/pkg/gun_proto"
	"github.com/daeuniverse/outbound/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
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
	ech           ech.Options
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

type ClientConn struct {
	gunConn
	tun proto.GunService_TunClient
}

func NewClientConn(tun proto.GunService_TunClient, closer context.CancelFunc) *ClientConn {
	return &ClientConn{
		gunConn: makeGunConn(tun, closer),
		tun:     tun,
	}
}

func (c *ClientConn) CloseWrite() error {
	c.muSend.Lock()
	defer c.muSend.Unlock()
	return c.tun.CloseSend()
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
	ECH       ech.Options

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
		parent := d.ParentDialer
		d.mu.Unlock()

		meta, closeOnStreamEnd, cachedKey, hasCachedKey, err := getGrpcClientConnForOwner(ctx, d, gen, parent, d.ServerName, address, d.AllowInsecure, d.UserAgent, d.ECH)
		if err != nil {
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

func grpcCCKey(dialer netproxy.Dialer, address, serverName string, allowInsecure bool, userAgent string, echOpts ech.Options) (grpcCCCacheKey, bool) {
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
		ech:           echOpts,
	}, true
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

func getGrpcClientConnForOwner(ctx context.Context, owner *Dialer, ownerGen uint64, dialer netproxy.Dialer, serverName string, address string, allowInsecure bool, userAgent string, echOpts ech.Options) (*clientConnMeta, func(), grpcCCCacheKey, bool, error) {
	key, cacheable := grpcCCKey(dialer, address, serverName, allowInsecure, userAgent, echOpts)
	if cacheable {
		// Check globalCCMap BEFORE loading certificates or allocating TLS credentials.
		globalCCAccess.Lock()
		if globalCCMap == nil {
			globalCCMap = make(map[grpcCCCacheKey]*clientConnMeta)
		}
		if cached, found := globalCCMap[key]; found && cached.cc.GetState() != connectivity.Shutdown {
			addMetaOwnerLocked(cached, owner, ownerGen)
			globalCCAccess.Unlock()
			return cached, nil, key, true, nil
		}
		globalCCAccess.Unlock()
	}

	echState, err := ech.NewState(echOpts)
	if err != nil {
		return nil, nil, grpcCCCacheKey{}, false, err
	}

	roots, err := cert.GetSystemCertPool()
	if err != nil {
		return nil, nil, grpcCCCacheKey{}, false, fmt.Errorf("failed to get system certificate pool: %w", err)
	}
	var certOption grpc.DialOption
	if echState != nil {
		certOption = grpc.WithTransportCredentials(&echCreds{
			baseCfg: &tls.Config{
				ServerName:         serverName,
				RootCAs:            roots,
				InsecureSkipVerify: allowInsecure,
				NextProtos:         []string{"h2"},
			},
			echState: echState,
			dialer:   dialer,
			address:  address,
		})
	} else {
		certOption = grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{ServerName: serverName, RootCAs: roots, InsecureSkipVerify: allowInsecure}))
	}

	meta := &clientConnMeta{}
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
		return nil, nil, grpcCCCacheKey{}, false, err
	}
	if !cacheable {
		return meta, func() { _ = meta.cc.Close() }, grpcCCCacheKey{}, false, nil
	}
	globalCCAccess.Lock()
	if existing, found := globalCCMap[key]; found && existing.cc.GetState() != connectivity.Shutdown {
		addMetaOwnerLocked(existing, owner, ownerGen)
		globalCCAccess.Unlock()
		_ = meta.cc.Close()
		return existing, nil, key, true, nil
	}
	addMetaOwnerLocked(meta, owner, ownerGen)
	globalCCMap[key] = meta
	globalCCAccess.Unlock()
	return meta, nil, key, true, nil
}

// echCreds implements credentials.TransportCredentials with ECH resolution and
// transparent single-attempt retry on ECHRejectionError over a fresh TCP conn.
type echCreds struct {
	baseCfg  *tls.Config
	echState *ech.State
	dialer   netproxy.Dialer
	address  string
}

func (c *echCreds) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{
		SecurityProtocol: "tls",
		SecurityVersion:  "1.3",
		ServerName:       c.baseCfg.ServerName,
	}
}

func (c *echCreds) handshake(ctx context.Context, rawConn net.Conn, serverName string, echList []byte) (*tls.Conn, error) {
	cfg := c.baseCfg.Clone()
	cfg.ServerName = serverName
	ech.ApplyStdTLS(cfg, echList)
	conn := tls.Client(rawConn, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func (c *echCreds) ClientHandshake(ctx context.Context, authority string, rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	serverName := c.baseCfg.ServerName
	if serverName == "" {
		host, _, err := net.SplitHostPort(authority)
		if err != nil {
			host = authority
		}
		serverName = host
	}
	echList, err := c.echState.Resolve(ctx, serverName)
	if err != nil {
		return nil, nil, err
	}
	conn, err := c.handshake(ctx, rawConn, serverName, echList)
	if err != nil {
		if retryList, ok := c.echState.HandleRejection(serverName, err); ok && c.dialer != nil {
			retryRaw, derr := c.dialer.DialContext(ctx, "tcp", c.address)
			if derr != nil {
				return nil, nil, derr
			}
			conn, err = c.handshake(ctx, retryRaw, serverName, retryList)
			if err != nil {
				return nil, nil, err
			}
		} else {
			return nil, nil, err
		}
	}
	state := conn.ConnectionState()
	if state.NegotiatedProtocol == "" {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("ech grpc: missing negotiated ALPN protocol")
	}
	return conn, credentials.TLSInfo{
		State: state,
		CommonAuthInfo: credentials.CommonAuthInfo{
			SecurityLevel: credentials.PrivacyAndIntegrity,
		},
	}, nil
}

func (c *echCreds) ServerHandshake(net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, errors.New("ech grpc: server handshake unsupported")
}

func (c *echCreds) Clone() credentials.TransportCredentials {
	return &echCreds{
		baseCfg:  c.baseCfg.Clone(),
		echState: c.echState,
		dialer:   c.dialer,
		address:  c.address,
	}
}

func (c *echCreds) OverrideServerName(serverNameOverride string) error {
	c.baseCfg.ServerName = serverNameOverride
	return nil
}
