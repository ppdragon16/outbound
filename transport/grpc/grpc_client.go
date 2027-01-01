package grpc

import (
	"context"
	"fmt"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/common/tlscert"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	proto "github.com/daeuniverse/outbound/pkg/gun_proto"
	"github.com/daeuniverse/outbound/protocol"
	transportTls "github.com/daeuniverse/outbound/transport/tls"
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
	echDNS        string
	tlsHandled    bool
	tlsImpl       string
	utlsImitate   string
	tlsFragment   bool
	tlsFragLen    string
	tlsFragInt    string
	tls           tlscert.Options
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
	UserAgent  string
	ECH        ech.Options
	TLSHandled bool
	TLSOption  *dialer.ExtraOption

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
	var closeOnce sync.Once
	closeStream := func() {
		closeOnce.Do(streamCloser)
	}
	var timedOut atomic.Bool
	var canceled atomic.Bool
	timer := time.AfterFunc(grpcStreamSetupTimeout, func() {
		timedOut.Store(true)
		closeStream()
	})
	var stopCtx func() bool
	if dialCtx.Done() != nil {
		stopCtx = context.AfterFunc(dialCtx, func() {
			canceled.Store(true)
			closeStream()
		})
	}
	tun, err := newStream(streamCtx)
	timerStopped := timer.Stop()
	ctxStopped := true
	if stopCtx != nil {
		ctxStopped = stopCtx()
	}
	if !ctxStopped || canceled.Load() {
		closeStream()
		return nil, dialCtx.Err()
	}
	if !timerStopped || timedOut.Load() {
		closeStream()
		return nil, fmt.Errorf("grpc tun stream setup timed out after %v", grpcStreamSetupTimeout)
	}
	if err != nil {
		closeStream()
		return nil, err
	}
	return tun, nil
}

func (d *Dialer) DialContext(ctx context.Context, network string, address string) (net.Conn, error) {
	switch network {
	case "tcp":
		d.mu.Lock()
		gen := d.disconnectGen
		parent := d.ParentDialer
		tlsHandled := d.TLSHandled
		var tlsOptVal dialer.ExtraOption
		hasTLSOpt := false
		if d.TLSOption != nil {
			tlsOptVal = *d.TLSOption
			hasTLSOpt = true
		}
		d.mu.Unlock()

		meta, closeOnStreamEnd, cachedKey, hasCachedKey, err := getGrpcClientConnForOwner(ctx, d, gen, parent, d.ServerName, address, d.AllowInsecure, d.UserAgent, d.ECH, tlsHandled, tlsOptVal, hasTLSOpt)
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
	return grpcCCKeyFull(dialer, address, serverName, allowInsecure, userAgent, echOpts, false, dialerExtraZero, false)
}

var dialerExtraZero dialer.ExtraOption

func grpcCCKeyFull(parent netproxy.Dialer, address, serverName string, allowInsecure bool, userAgent string, echOpts ech.Options, tlsHandled bool, tlsOpt dialer.ExtraOption, hasTLSOpt bool) (grpcCCCacheKey, bool) {
	dk, ok := comparableDialerKey(parent)
	if !ok {
		return grpcCCCacheKey{}, false
	}
	key := grpcCCCacheKey{
		dialer:        dk,
		address:       address,
		serverName:    serverName,
		allowInsecure: allowInsecure,
		userAgent:     userAgent,
		ech:           echOpts,
		tlsHandled:    tlsHandled,
	}
	if !tlsHandled {
		key.tlsImpl = "tls"
		if hasTLSOpt {
			if tlsOpt.AllowInsecure {
				key.allowInsecure = true
			}
			if echOpts.IsEnabled() && echOpts.DNS == "" {
				key.echDNS = tlsOpt.ECHDNS
			}
			if tlsOpt.TlsImplementation != "" {
				key.tlsImpl = tlsOpt.TlsImplementation
			}
			if key.tlsImpl == "utls" {
				key.utlsImitate = tlsOpt.UtlsImitate
			}
			if tlsOpt.TlsFragment {
				key.tlsFragment = true
				key.tlsFragLen = tlsOpt.TlsFragmentLength
				key.tlsFragInt = tlsOpt.TlsFragmentInterval
			}
			key.tls = tlsOpt.TLS
		}
	}
	return key, true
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

func getGrpcClientConnForOwner(ctx context.Context, owner *Dialer, ownerGen uint64, parent netproxy.Dialer, serverName string, address string, allowInsecure bool, userAgent string, echOpts ech.Options, tlsHandled bool, tlsOpt dialer.ExtraOption, hasTLSOpt bool) (*clientConnMeta, func(), grpcCCCacheKey, bool, error) {
	key, cacheable := grpcCCKeyFull(parent, address, serverName, allowInsecure, userAgent, echOpts, tlsHandled, tlsOpt, hasTLSOpt)
	if cacheable {
		// Check globalCCMap BEFORE constructing TLS dialers.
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

	transportDialer := parent
	if !tlsHandled {
		tlsCfg := &transportTls.TLSConfig{
			Host:          address,
			Sni:           serverName,
			Alpn:          "h2",
			AllowInsecure: allowInsecure,
			ECH:           echOpts,
		}
		var tlsOptPtr *dialer.ExtraOption
		if hasTLSOpt {
			tlsOptPtr = &tlsOpt
		}
		td, err := tlsCfg.Dialer(tlsOptPtr, parent)
		if err != nil {
			return nil, nil, grpcCCCacheKey{}, false, err
		}
		transportDialer = td
	}

	meta := &clientConnMeta{}
	opts := []grpc.DialOption{
		// Keep SecurityProtocol="tls" so grpc-go emits HTTP/2 :scheme: https even
		// though the TLS handshake already ran inside WithContextDialer.
		grpc.WithTransportCredentials(tlsPassthroughCreds{serverName: serverName}),
		grpc.WithContextDialer(func(ctxGrpc context.Context, s string) (net.Conn, error) {
			return transportDialer.DialContext(ctxGrpc, "tcp", s)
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
	if serverName != "" {
		opts = append(opts, grpc.WithAuthority(serverName))
	}
	// Only override gRPC's own UA when a fingerprint-consistent one was
	// derived; an empty WithUserAgent would blank the header entirely.
	if userAgent != "" {
		opts = append(opts, grpc.WithUserAgent(userAgent))
	}
	var err error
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

type tlsPassthroughAuthInfo struct {
	credentials.CommonAuthInfo
}

func (tlsPassthroughAuthInfo) AuthType() string { return "tls" }

// tlsPassthroughCreds marks an already-TLS-handshaked WithContextDialer
// connection as TLS so grpc-go sends HTTP/2 :scheme: https.
type tlsPassthroughCreds struct {
	serverName string
}

func (c tlsPassthroughCreds) ClientHandshake(_ context.Context, _ string, rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return rawConn, tlsPassthroughAuthInfo{CommonAuthInfo: credentials.CommonAuthInfo{SecurityLevel: credentials.PrivacyAndIntegrity}}, nil
}

func (c tlsPassthroughCreds) ServerHandshake(net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, fmt.Errorf("grpc tlsPassthroughCreds: server handshake unsupported")
}

func (c tlsPassthroughCreds) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "tls", ServerName: c.serverName}
}

func (c tlsPassthroughCreds) Clone() credentials.TransportCredentials { return c }

func (c tlsPassthroughCreds) OverrideServerName(name string) error { return nil }

func (c tlsPassthroughCreds) ValidateAuthority(string) error { return nil }
