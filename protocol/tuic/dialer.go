package tuic

import (
	"context"
	"fmt"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/common/quicwin"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pkg/logger"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/protocol/tuic/common"
	"github.com/daeuniverse/quic-go"
	"github.com/google/uuid"
	utls "github.com/refraction-networking/utls"
)

func init() {
	protocol.Register("tuic", NewDialer)
}

type Dialer struct {
	clientRing *clientRing

	proxyAddress string
	// addrs is the refreshable candidate list (IPv4-first): re-resolves when
	// stale or after a failed connect, falling back to the cached list on DNS
	// hiccups, so rotated entry IPs heal without a daemon restart.
	addrs  *C.AddrCache
	dialFn common.DialFunc
	// sharedTransport is the single QUIC transport shared across all clientImpls.
	// Created lazily on first use; all subsequent calls reuse it.
	sharedTransport atomic.Pointer[quic.Transport]
	transportMu     sync.Mutex // serializes creation and teardown of sharedTransport
	lifecycleMu     sync.Mutex // serializes Connect and Disconnect transitions
	closed          bool       // guarded by transportMu
	nextDialer      netproxy.Dialer
}

func NewDialer(nextDialer netproxy.Dialer, header protocol.Header) (netproxy.Dialer, error) {
	id, err := uuid.Parse(header.User)
	if err != nil {
		return nil, fmt.Errorf("parse UUID: %w", err)
	}
	// ensure server's incoming stream can handle correctly, increase to 1.1x
	maxOpenIncomingStreams := int64(100)
	quicMaxOpenIncomingStreams := int64(maxOpenIncomingStreams)
	quicMaxOpenIncomingStreams = quicMaxOpenIncomingStreams + int64(math.Ceil(float64(quicMaxOpenIncomingStreams)/10.0))
	reservedStreamsCapability := max(maxOpenIncomingStreams/5, 1)
	if reservedStreamsCapability > 5 {
		reservedStreamsCapability = 5
	}
	maxDatagramFrameSize := 1452 // quic-go MaxPacketBufferSize
	udpRelayMode := common.NATIVE
	if header.Flags&protocol.Flags_Tuic_UdpRelayModeQuic > 0 {
		logger.Warnf("tuic: udp_relay_mode=quic is disabled due to per-packet stream overhead; falling back to native (use udp_over_stream=1 for stream-based UDP)")
	}
	// cwnd doubles as the brutal congestion controller's target bandwidth
	// (bytes per second) when congestion_control=brutal; 0 lets the
	// controller fall back to BBR.
	cwnd := 0
	if v, ok := header.Feature2.(int); ok {
		cwnd = v
	}
	// cc names the congestion controller the link asked for ("" = default).
	cc, _ := header.Feature1.(string)
	echState, err := ech.NewState(header.ECH)
	if err != nil {
		return nil, err
	}
	// Pre-resolve proxy addresses (IPv4-first) to seed the candidate cache;
	// the cache re-resolves when stale or after a failed connect and races
	// the QUIC handshake across the candidates.
	proxyAddrs, err := direct.ResolveUDPAddrsWithDialer(context.Background(), nextDialer, header.ProxyAddress)
	if err != nil {
		return nil, fmt.Errorf("resolve proxy address: %w", err)
	}
	d := &Dialer{
		proxyAddress: header.ProxyAddress,
		addrs: C.NewAddrCache(proxyAddrs, func() ([]net.Addr, error) {
			return direct.ResolveUDPAddrsWithDialer(context.Background(), nextDialer, header.ProxyAddress)
		}),
		nextDialer: nextDialer,
	}
	// Pre-create the dial function to avoid per-call closure allocation.
	// The first call creates a UDP socket + Transport; subsequent calls return the
	// cached transport, so all clientImpls share one UDP socket and Transport.
	d.dialFn = func(ctx context.Context, dialer netproxy.Dialer) (transport *quic.Transport, addrs []net.Addr, err error) {
		d.transportMu.Lock()
		if d.closed {
			d.transportMu.Unlock()
			return nil, nil, net.ErrClosed
		}
		st := d.sharedTransport.Load()
		if st == nil {
			pc, err := dialer.ListenPacket(ctx, d.proxyAddress)
			if err != nil {
				d.transportMu.Unlock()
				return nil, nil, err
			}
			st = &quic.Transport{Conn: pc}
			d.sharedTransport.Store(st)
		}
		d.transportMu.Unlock()
		addrs, err = d.addrs.Get()
		if err != nil {
			return nil, nil, err
		}
		return st, addrs, nil
	}
	win := quicwin.ForRxBytesPerSecWithRTT(header.QuicRxBytesPerSec, header.QuicRxRTT)
	zeroRTT := header.Flags&protocol.Flags_Quic_ZeroRTT != 0
	var nodeSessionCache utls.ClientSessionCache
	if zeroRTT && header.TlsConfig != nil &&
		(header.TlsConfig.InsecureSkipVerify || header.TlsConfig.VerifyPeerCertificate != nil ||
			header.TlsConfig.VerifyConnection != nil || header.TlsConfig.RootCAs != nil ||
			len(header.TlsConfig.Certificates) > 0) {
		nodeSessionCache = utls.NewLRUClientSessionCache(64)
	}
	d.clientRing = newClientRing(func(capabilityCallback func(n int64)) *clientImpl {
		return &clientImpl{
			ClientOption: &ClientOption{
				ProxyAddress: header.ProxyAddress,
				TlsConfig:    header.TlsConfig,
				ECH:          echState,
				QuicConfig: &quic.Config{
					InitialStreamReceiveWindow:     win.InitialStream,
					MaxStreamReceiveWindow:         win.MaxStream,
					InitialConnectionReceiveWindow: win.InitialConn,
					MaxConnectionReceiveWindow:     win.MaxConn,
					MaxIncomingStreams:             quicMaxOpenIncomingStreams,
					KeepAlivePeriod:                3 * time.Second,
					DisablePathMTUDiscovery:        false,
					EnableDatagrams:                true,
					HandshakeIdleTimeout:           8 * time.Second,
					CapabilityCallback:             capabilityCallback,
					Versions:                       protocol.QuicVersions(header.Flags),
					// InitialCongestionControl is populated per dial attempt on
					// a cloned quic.Config inside getQuicConn so happy-eyeballs
					// candidates and reconnects never share one stateful sender.
				},
				Uuid:                  id,
				Password:              header.Password,
				UdpRelayMode:          udpRelayMode,
				CongestionController:  cc,
				ReduceRtt:             true,
				ZeroRTT:               zeroRTT,
				SessionCache:          nodeSessionCache,
				CWND:                  uint64(cwnd),
				MaxUdpRelayPacketSize: maxDatagramFrameSize,
			},
			udp:                true,
			sharedTransportPtr: &d.sharedTransport,
			sharedAddrs:        d.addrs,
		}
	}, reservedStreamsCapability)
	return d, nil
}

// DialContext implements netproxy.Dialer.
func (d *Dialer) DialContext(ctx context.Context, network string, addr string) (c net.Conn, err error) {
	switch network {
	case "tcp", "udp":
		mdata, err := protocol.ParseMetadata(addr)
		if err != nil {
			return nil, err
		}
		mdata.IsClient = true
		if network == "tcp" {
			tcpConn, err := d.clientRing.DialContextWithDialer(ctx, &mdata, d.nextDialer,
				d.dialFn,
			)
			if err != nil {
				return nil, err
			}
			return tcpConn, nil
		} else {
			udpConn, err := d.clientRing.ListenPacketWithDialer(ctx, &mdata, d.nextDialer,
				d.dialFn,
			)
			if err != nil {
				return nil, err
			}
			return &netproxy.BindPacketConn{
				PacketConn: udpConn,
				Address:    netproxy.NewAddr("udp", addr),
			}, nil
		}

	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

// ListenPacket implements netproxy.Dialer.
func (d *Dialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	mdata, err := protocol.ParseMetadata(addr)
	if err != nil {
		return nil, err
	}
	mdata.IsClient = true
	return d.clientRing.ListenPacketWithDialer(ctx, &mdata, d.nextDialer,
		d.dialFn,
	)
}

// Connect implements netproxy.Dialer.
func (d *Dialer) Connect() error {
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()
	if err := d.nextDialer.Connect(); err != nil {
		return err
	}
	d.transportMu.Lock()
	d.closed = false
	old := d.sharedTransport.Swap(nil)
	d.transportMu.Unlock()
	if old != nil {
		old.Close()
		if old.Conn != nil {
			_ = old.Conn.Close()
		}
	}
	d.clientRing.Reopen()
	return nil
}

// Disconnect implements netproxy.Dialer.
// It is called when the dialer is permanently removed (e.g. via update-sub
// or daemon shutdown). It cleans up all tuic-specific resources: shared
// QUIC transport, client ring, and all clientImpl QUIC connections.
func (d *Dialer) Disconnect() error {
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()
	// Mark closed first under transportMu so no concurrent dialFn can recreate
	// and leak a transport while the ring is tearing down.
	d.transportMu.Lock()
	d.closed = true
	d.transportMu.Unlock()
	// Close all clientImpls in the ring (cancels contexts, closes QUIC connections).
	d.clientRing.Close()
	// Tear down the shared QUIC transport atomically under transportMu.
	d.transportMu.Lock()
	if st := d.sharedTransport.Swap(nil); st != nil {
		st.Close()
		if st.Conn != nil {
			_ = st.Conn.Close()
		}
	}
	d.transportMu.Unlock()
	return d.nextDialer.Disconnect()
}

// Alive implements netproxy.Dialer.
func (d *Dialer) Alive() bool {
	return d.nextDialer.Alive()
}
