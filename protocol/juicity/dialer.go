package juicity

import (
	"context"
	"fmt"
	"math"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/common/quicwin"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/protocol/tuic/common"
	"github.com/daeuniverse/quic-go"
	"github.com/google/uuid"
)

func init() {
	protocol.Register("juicity", NewDialer)
}

type Dialer struct {
	clientRing *clientRing

	proxyAddress string
	// addrs is the refreshable candidate list (IPv4-first): re-resolves when
	// stale or after a failed connect, falling back to the cached list on DNS
	// hiccups, so rotated entry IPs heal without a daemon restart.
	addrs           *C.AddrCache
	dialFn          common.DialFunc                // cached dial function, avoids per-call closure allocation
	sharedTransport atomic.Pointer[quic.Transport] // shared QUIC transport across all clientImpls; created on first use
	transportMu     sync.Mutex                     // serializes creation and teardown of sharedTransport
	lifecycleMu     sync.Mutex                     // serializes Connect and Disconnect transitions
	closed          bool                           // guarded by transportMu
	nextDialer      netproxy.Dialer
}

func NewDialer(nextDialer netproxy.Dialer, header protocol.Header) (netproxy.Dialer, error) {
	id, err := uuid.Parse(header.User)
	if err != nil {
		return nil, fmt.Errorf("parse UUID: %w", err)
	}
	// Feature1 carries the congestion controller name. An unchecked assertion
	// panicked the daemon on a malformed link instead of rejecting the config.
	// cc names the congestion controller the link asked for ("" = default).
	var cc string
	if header.Feature1 != nil {
		var ok bool
		cc, ok = header.Feature1.(string)
		if !ok {
			return nil, fmt.Errorf("invalid juicity congestion controller: %T", header.Feature1)
		}
	}
	cwnd := 0
	if v, ok := header.Feature2.(int); ok && v > 0 {
		cwnd = v
	}
	// ensure server's incoming stream can handle correctly, increase to 1.1x
	maxOpenIncomingStreams := int64(100)
	quicMaxOpenIncomingStreams := int64(maxOpenIncomingStreams)
	quicMaxOpenIncomingStreams = quicMaxOpenIncomingStreams + int64(math.Ceil(float64(quicMaxOpenIncomingStreams)/10.0))
	reservedStreamsCapability := max(maxOpenIncomingStreams/5, 1)
	if reservedStreamsCapability > 5 {
		reservedStreamsCapability = 5
	}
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
	d.clientRing = newClientRing(func(capabilityCallback func(n int64)) *clientImpl {
		ctx, cancel := context.WithCancel(context.Background())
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
					KeepAlivePeriod:                5 * time.Second,
					DisablePathMTUDiscovery:        false,
					EnableDatagrams:                false,
					HandshakeIdleTimeout:           8 * time.Second,
					CapabilityCallback:             capabilityCallback,
					Versions:                       protocol.QuicVersions(header.Flags),
					// InitialCongestionControl is populated per dial attempt on
					// a cloned quic.Config inside getQuicConn so happy-eyeballs
					// candidates and reconnects never share one stateful sender.
				},
				Uuid:                 id,
				Password:             header.Password,
				CongestionController: cc,
				CWND:                 uint64(cwnd),
				Ctx:                  ctx,
				Cancel:               cancel,
				UnderlayAuth:         make(chan *UnderlayAuth, 64),
			},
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
		if network == "udp" {
			switch mdata.Port {
			case 0:
				iv, psk, err := d.clientRing.DialAuth(ctx, &Metadata{
					Metadata: mdata,
					Network:  network,
				}, d.nextDialer, d.dialFn)
				if err != nil {
					return nil, err
				}
				innerAddr, err := C.ResolveUDPAddrContext(ctx, net.JoinHostPort(mdata.Hostname, strconv.Itoa(int(mdata.Port))))
				if err != nil {
					return nil, err
				}
				transport, addrs, err := d.dialFn(ctx, d.nextDialer)
				if err != nil {
					return nil, err
				}
				if len(addrs) == 0 {
					return nil, fmt.Errorf("no resolved proxy address")
				}
				proxyAddr, ok := addrs[0].(*net.UDPAddr)
				if !ok {
					return nil, fmt.Errorf("unexpected proxy address type: %T", addrs[0])
				}
				pktConn := &TransportPacketConn{
					Transport:       transport,
					sharedTransport: true,
					proxyAddr:       proxyAddr,
					tgt:             innerAddr.AddrPort(),
					masterKey:       psk,
					firstIv:         iv,
				}
				return &netproxy.BindPacketConn{
					PacketConn: pktConn,
					Address:    netproxy.NewAddr("udp", addr),
				}, nil
			}
		}
		conn, err := d.clientRing.DialContext(ctx, &Metadata{
			Metadata: mdata,
			Network:  network,
		}, d.nextDialer,
			d.dialFn,
		)
		if err != nil {
			return nil, err
		}
		if network == "tcp" {
			conn.startInitialFlushTimer()
			return conn, nil
		} else {
			// UDP packet conn wrapping a QUIC stream
			return &netproxy.BindPacketConn{
				PacketConn: &PacketConn{Conn: conn},
				Address:    netproxy.NewAddr("udp", addr),
			}, nil
		}

	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

// ListenPacket implements netproxy.Dialer.
func (d *Dialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	// For juicity, we use a QUIC stream as the UDP transport.
	mdata, err := protocol.ParseMetadata(addr)
	if err != nil {
		return nil, err
	}
	mdata.IsClient = true
	conn, err := d.clientRing.DialContext(ctx, &Metadata{
		Metadata: mdata,
		Network:  "udp",
	}, d.nextDialer,
		d.dialFn,
	)
	if err != nil {
		return nil, err
	}
	return &PacketConn{Conn: conn}, nil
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
// or daemon shutdown). It cleans up all juicity-specific resources: shared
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
	_ = d.clientRing.Close()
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
