package tuic

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"

	C "github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/tuic/common"
	"github.com/daeuniverse/outbound/protocol/tuic/congestion"
	"github.com/daeuniverse/quic-go"
)

const Ver5 = 0x5

type ClientOption struct {
	// proxyAddress is the configured proxy server (host:port), reported with
	// the handshake time so the daemon can attribute it to its dialer.
	ProxyAddress          string
	TlsConfig             *utls.Config
	ECH                   *ech.State
	QuicConfig            *quic.Config
	Uuid                  [16]byte
	Password              string
	UdpRelayMode          common.UdpRelayMode
	MaxUdpRelayPacketSize int
	CongestionController  string
	ReduceRtt             bool
	// ZeroRTT keeps a TLS session cache and dials with DialEarly, so a
	// reconnect resumes from the server's ticket (requires the server to run
	// with zero_rtt_handshake). The AUTH token is still derived from the
	// completed handshake - ConnectionState blocks on the handshake mutex -
	// so resumption never changes what is authenticated; it only makes the
	// handshake itself cheaper (no certificate verification, fewer packets).
	ZeroRTT bool
	// SessionCache optionally supplies the TLS session cache when ZeroRTT is
	// enabled, keeping custom-TLS or insecure nodes isolated from the global cache.
	SessionCache utls.ClientSessionCache
	// CWND carries the brutal controller's target bandwidth (bytes per
	// second); ignored by other controllers.
	CWND uint64
}

type clientImpl struct {
	*ClientOption
	udp bool

	underConn    net.PacketConn
	quicConn     quic.Connection
	sessionCache utls.ClientSessionCache
	connMutex    sync.Mutex

	closed atomic.Bool

	udpIncomingPacketsMap sync.Map

	onClose func()

	// Shared transport support: when non-nil, points to Dialer.sharedTransport.
	// All clientImpls share one UDP socket + Transport instead of creating one each.
	sharedTransportPtr *atomic.Pointer[quic.Transport]
	// sharedAddrs is the Dialer's refreshable candidate cache; Get re-resolves
	// when the list is stale or the previous connect failed.
	sharedAddrs *C.AddrCache
}

func (t *clientImpl) getQuicConn(ctx context.Context, dialer netproxy.Dialer, dialFn common.DialFunc) (quic.Connection, error) {
	var hsDur time.Duration
	var reportHS bool
	defer func() {
		if reportHS {
			protocol.ReportHandshake(t.ProxyAddress, hsDur)
		}
	}()
	var (
		closeQuic  quic.Connection
		closeUnder net.PacketConn
		closeErr   error
	)
	defer func() {
		if closeQuic != nil || closeUnder != nil {
			closeTuicResources(closeQuic, closeUnder, closeErr)
		}
	}()
	t.connMutex.Lock()
	defer t.connMutex.Unlock()
	if t.closed.Load() {
		return nil, common.ErrClientClosed
	}
	if t.quicConn != nil {
		select {
		case <-t.quicConn.Context().Done():
			deadConn := t.quicConn
			t.quicConn = nil
			closeQuic, closeUnder = t.forceCloseLocked(deadConn)
			closeErr = common.ErrClientClosed
			return nil, common.ErrClientClosed
		default:
		}
		return t.quicConn, nil
	}
	hsStart := time.Now()
	// Try the shared transport first (nil means this clientImpl manages its own).
	var transport *quic.Transport
	var addrs []net.Addr
	var err error
	if t.sharedTransportPtr != nil {
		if st := t.sharedTransportPtr.Load(); st != nil {
			transport = st
			if t.sharedAddrs != nil {
				// Get never fails here: the cache is always seeded by
				// NewDialer and resolution failures fall back to the cached
				// list.
				addrs, _ = t.sharedAddrs.Get()
			}
		}
	}
	if transport == nil {
		transport, addrs, err = dialFn(ctx, dialer)
		if err != nil {
			return nil, err
		}
	}
	// tuic must not authenticate over 0-RTT *by accident*: the v5 AUTH token
	// is the TLS exporter of the *completed* handshake, so exporting before
	// the handshake finishes either fails or yields a value the server does
	// not derive (and the server answers with the opaque
	// "Application error 0x0 (remote)"). With no cache there is never a
	// resumption, so the cache is refused unless the link opted into 0-RTT;
	// the opted-in path still authenticates only after the completed
	// handshake (ensureFullHandshake), which is what makes resumption safe.
	tlsConf := t.TlsConfig.Clone()
	if t.ZeroRTT {
		switch {
		case t.SessionCache != nil:
			tlsConf.ClientSessionCache = t.SessionCache
		case tlsConf.InsecureSkipVerify || tlsConf.VerifyPeerCertificate != nil ||
			tlsConf.VerifyConnection != nil || tlsConf.RootCAs != nil ||
			len(tlsConf.Certificates) > 0:
			if t.sessionCache == nil {
				t.sessionCache = utls.NewLRUClientSessionCache(64)
			}
			tlsConf.ClientSessionCache = t.sessionCache
		default:
			tlsConf.ClientSessionCache = protocol.ZeroRTTSessionCache()
		}
	} else {
		tlsConf.ClientSessionCache = nil
	}
	var initialECH []byte
	if t.ECH != nil {
		initialECH, err = t.ECH.Resolve(ctx, tlsConf.ServerName)
		if err != nil {
			if t.sharedTransportPtr == nil {
				transport.Close()
				transport.Conn.Close()
			}
			return nil, err
		}
	}
	// Race the QUIC handshake across all resolved addresses (happy-eyeballs).
	quicConn, err := C.Race(ctx, addrs, func(ctx context.Context, addr net.Addr) (quic.Connection, error) {
		qc, derr := t.dialCandidate(ctx, transport, addr, tlsConf, initialECH)
		if retryList, ok := t.ECH.HandleRejection(tlsConf.ServerName, derr); ok {
			return t.dialCandidate(ctx, transport, addr, tlsConf, retryList)
		}
		return qc, derr
	}, func(qc quic.Connection) {
		_ = qc.CloseWithError(0, "")
	})
	// Feed the outcome back so a failed connect forces re-resolution next
	// time (e.g. rotated entry IPs).
	if t.sharedAddrs != nil {
		t.sharedAddrs.Report(err == nil)
	}
	if err != nil {
		// Only close the transport if we own it (not shared).
		if t.sharedTransportPtr == nil {
			transport.Close()
			transport.Conn.Close()
		}
		return nil, err
	}

	// The token exporter is only final once the handshake has completed, so
	// always wait for it before authenticating; a 0-RTT connection is only
	// acceptable when the link opted in (its handshake is a resumption).
	quicConn, err = ensureFullHandshake(ctx, quicConn, t.ZeroRTT)
	if err != nil {
		_ = quicConn.CloseWithError(ProtocolError, err.Error())
		if t.sharedTransportPtr == nil {
			_ = transport.Close()
			_ = transport.Conn.Close()
		}
		return nil, err
	}

	// BBR/BBRv3 were installed at dial time (QuicConfig.InitialCongestionControl);
	// only brutal is swapped in after the handshake, because its target
	// bandwidth is the link's cwnd value.
	if t.CongestionController == "brutal" && t.CWND > 0 {
		common.SetCongestionController(quicConn, t.CongestionController, t.CWND)
	}

	// Authenticate synchronously: tuic v5 requires the AUTH command to be
	// sent before any other stream, and the async version raced dae's very
	// first connect stream - the server answered by closing the connection
	// with application error 0x0, surfacing as a failed DNS connectivity
	// check ("failed to read DNS resp payload length"). The auth uni-stream
	// write is local and buffered, so doing it inline costs nothing extra.
	if err := t.sendAuthentication(quicConn); err != nil {
		// The caller holds connMutex and owns cleanup: sendAuthentication
		// must not call deferQuicConn (that re-enters forceClose and
		// deadlocks on this mutex). Tear the connection down here; a shared
		// transport belongs to other clients, so only its connection dies.
		_ = quicConn.CloseWithError(ProtocolError, err.Error())
		if t.sharedTransportPtr == nil {
			_ = transport.Close()
			_ = transport.Conn.Close()
		}
		return nil, err
	}

	if t.udp && t.UdpRelayMode == common.QUIC {
		go func() {
			_ = t.handleUniStream(quicConn)
		}()
	}
	go func() {
		_ = t.handleMessage(quicConn) // always handleMessage because tuicV5 using datagram to send the Heartbeat
	}()

	hsDur = time.Since(hsStart)
	reportHS = true
	// Track underConn only for non-shared transports, so Close() skips shared ones.
	if t.sharedTransportPtr == nil {
		t.underConn = transport.Conn
	}
	t.quicConn = quicConn
	return quicConn, nil
}

func (t *clientImpl) dialCandidate(ctx context.Context, transport *quic.Transport, addr net.Addr, tlsConf *utls.Config, echList []byte) (quic.Connection, error) {
	quicConf := t.dialQuicConfig(addr)
	if len(echList) > 0 {
		attemptTLS := tlsConf.Clone()
		attemptTLS.ClientSessionCache = nil
		ech.ApplyUTLS(attemptTLS, echList)
		return transport.Dial(ctx, addr, attemptTLS, quicConf)
	}
	if t.ReduceRtt || t.ZeroRTT {
		return transport.DialEarly(ctx, addr, tlsConf, quicConf)
	}
	return transport.Dial(ctx, addr, tlsConf, quicConf)
}

// dialQuicConfig returns a per-attempt quic.Config clone with a fresh initial
// congestion controller so concurrent happy-eyeballs candidates and reconnects
// never share one stateful sender.
func (t *clientImpl) dialQuicConfig(addr net.Addr) *quic.Config {
	var cfg *quic.Config
	if t.QuicConfig != nil {
		cfg = t.QuicConfig.Clone()
	} else {
		cfg = &quic.Config{}
	}
	if cfg.InitialCongestionControl == nil {
		cfg.InitialCongestionControl = congestion.NewInitialSender(t.CongestionController, addr)
	}
	return cfg
}

// Err0RTTNotUsable is returned when a connection was established with 0-RTT
// session resumption but the link did not opt into 0-RTT. Resumption is safe
// in itself (the token is derived after the completed handshake), but an
// unexpected cache means the node's handshake shape changed under us.
var Err0RTTNotUsable = errors.New("tuic: refusing a 0-RTT connection: the v5 auth token requires the completed TLS exporter (clear ClientSessionCache for this node, or set zero_rtt=1)")

// ensureFullHandshake waits for the QUIC handshake to complete and, unless the
// link opted into 0-RTT, refuses a connection that used it. The wait is what
// keeps authentication correct on a resumed connection too: ConnectionState
// blocks on the TLS handshake mutex, so the token is always derived from the
// final exporter - the same thing sing-box's zero_rtt_handshake client does.
func ensureFullHandshake(ctx context.Context, quicConn quic.Connection, zeroRTT bool) (quic.Connection, error) {
	// DialEarly returns a quic.EarlyConnection, which exposes
	// HandshakeComplete and NextConnection; a plain Dial is already past the
	// handshake, so the assertion simply does not match there.
	if early, ok := quicConn.(interface{ HandshakeComplete() <-chan struct{} }); ok {
		select {
		case <-early.HandshakeComplete():
		case <-ctx.Done():
			return quicConn, ctx.Err()
		case <-quicConn.Context().Done():
			return quicConn, quicConn.Context().Err()
		}
		if nextConn, ok := quicConn.(interface {
			NextConnection(context.Context) (quic.Connection, error)
		}); ok {
			next, err := nextConn.NextConnection(ctx)
			if err != nil {
				return quicConn, err
			}
			quicConn = next
			if err := quicConn.Context().Err(); err != nil {
				return quicConn, err
			}
		}
	}
	if !zeroRTT && quicConn.ConnectionState().Used0RTT {
		return quicConn, Err0RTTNotUsable
	}
	return quicConn, nil
}

// sendAuthentication writes the v5 AUTH command on a fresh uni stream. The
// caller (getQuicConn) holds connMutex until it returns and owns teardown on
// failure, so this function must NOT call deferQuicConn: that would re-enter
// forceClose and deadlock on the same mutex.
func (t *clientImpl) sendAuthentication(quicConn quic.Connection) (err error) {
	stream, err := quicConn.OpenUniStream()
	if err != nil {
		return err
	}
	buf := pool.NewPooledBuffer()
	defer buf.Reset()
	token, err := GenToken(quicConn.ConnectionState(), t.Uuid, t.Password)
	if err != nil {
		return err
	}
	err = NewAuthenticate(t.Uuid, token, Ver5).WriteTo(buf)
	if err != nil {
		return err
	}
	_, err = buf.WriteTo(stream)
	if err != nil {
		return err
	}
	// The FIN is best effort. A v5 server stops reading the one-shot
	// Authenticate stream as soon as it has consumed the command (sing-quic's
	// service does `defer stream.CancelRead(0)`), and when that STOP_SENDING
	// reaches the client before its FIN, quic-go refuses Close with "close
	// called for canceled stream N" and skips the FIN. The command above was
	// written in full, and a server that rejects the credentials closes the
	// connection with an auth error instead, so losing this race is a legal
	// peer ordering rather than an authentication result -- the reference
	// client discards the same Close error. Write failures still fail the
	// handshake. (Port of kdae 7f00c68f.)
	_ = stream.Close()
	return nil
}

var uniStreamReaderPool = sync.Pool{
	New: func() any { return bufio.NewReader(nil) },
}

func (t *clientImpl) handleUniStream(quicConn quic.Connection) (err error) {
	defer func() {
		t.deferQuicConn(quicConn, err)
	}()
	for {
		var stream quic.ReceiveStream
		stream, err = quicConn.AcceptUniStream(context.Background())
		if err != nil {
			return err
		}
		go func(stream quic.ReceiveStream) {
			var assocId uint16
			var hasAssoc bool
			var err error
			defer func() {
				if err != nil && hasAssoc {
					if val, loaded := t.udpIncomingPacketsMap.LoadAndDelete(assocId); loaded {
						val.(*Packets).Close()
					}
				}
				stream.CancelRead(0)
			}()
			reader := uniStreamReaderPool.Get().(*bufio.Reader)
			reader.Reset(stream)
			defer func() {
				reader.Reset(nil)
				uniStreamReaderPool.Put(reader)
			}()
			var headBuf [2]byte
			if _, err = io.ReadFull(reader, headBuf[:]); err != nil {
				return
			}
			commandHead := CommandHead{
				VER:  headBuf[0],
				TYPE: CommandType(headBuf[1]),
			}
			switch commandHead.TYPE {
			case PacketType:
				var packet *Packet
				packet, err = ReadPacketWithHead(&commandHead, reader)
				if err != nil {
					return
				}
				if t.udp && t.UdpRelayMode == common.QUIC {
					assocId = packet.ASSOC_ID
					hasAssoc = true
					if val, ok := t.udpIncomingPacketsMap.Load(assocId); ok {
						packets := val.(*Packets)
						packets.PushBack(packet)
					} else {
						// Association already closed: release the pool-backed packet.
						packet.Release()
					}
				} else {
					// Not dispatching to a UDP association: release the packet.
					packet.Release()
				}
			}
		}(stream)
	}
}

func (t *clientImpl) handleMessage(quicConn quic.Connection) (err error) {
	defer func() {
		t.deferQuicConn(quicConn, err)
	}()
	receiveCtx := context.Background()
	releaseDatagram := quicConn.ReleaseDatagram
	for {
		message, err := quicConn.ReceiveDatagram(receiveCtx)
		if err != nil {
			return err
		}
		if len(message) < 2 {
			quicConn.ReleaseDatagram(message)
			continue
		}
		switch CommandType(message[1]) {
		case PacketType:
			packet, parseErr := readPacketFromMessageZeroCopy(message, releaseDatagram)
			if parseErr != nil {
				quicConn.ReleaseDatagram(message)
				// Drop a single malformed UDP datagram instead of killing the
				// entire shared QUIC connection.
				continue
			}
			if t.udp && t.UdpRelayMode == common.NATIVE {
				assocId := packet.ASSOC_ID
				if val, ok := t.udpIncomingPacketsMap.Load(assocId); ok {
					val.(*Packets).PushBack(packet)
					continue
				}
			}
			// Packet not dispatched: release datagram + pool-backed resources.
			packet.Release()
		case HeartbeatType:
			quicConn.ReleaseDatagram(message)
		default:
			quicConn.ReleaseDatagram(message)
		}
	}
}

func (t *clientImpl) deferQuicConn(quicConn quic.Connection, err error) {
	if err == nil ||
		errors.Is(err, common.ErrTooManyOpenStreams) ||
		errors.Is(err, os.ErrDeadlineExceeded) {
		return
	}
	var datagramDropped *netproxy.ErrDatagramDropped
	var streamLimitErr *quic.StreamLimitReachedError
	var streamLimitVal quic.StreamLimitReachedError
	var streamErr *quic.StreamError
	var dgramTooLarge *quic.DatagramTooLargeError
	if errors.As(err, &datagramDropped) ||
		errors.As(err, &streamLimitErr) || errors.As(err, &streamLimitVal) ||
		errors.As(err, &streamErr) || errors.As(err, &dgramTooLarge) {
		return
	}
	t.forceClose(quicConn, err)
}

func (t *clientImpl) forceClose(quicConn quic.Connection, err error) {
	t.connMutex.Lock()
	closeQuic, closeUnder := t.forceCloseLocked(quicConn)
	t.connMutex.Unlock()
	closeTuicResources(closeQuic, closeUnder, err)
}

func closeTuicResources(quicConn quic.Connection, underConn net.PacketConn, err error) {
	if quicConn != nil {
		errStr := ""
		if err != nil {
			errStr = err.Error()
		}
		_ = quicConn.CloseWithError(ProtocolError, errStr)
	}
	if underConn != nil {
		_ = underConn.Close()
	}
}

// forceCloseLocked marks the client closed, triggers onClose, drains queued
// UDP packet channels, and returns any QUIC/underlay handles for immediate
// teardown outside t.connMutex. Caller must hold t.connMutex.
func (t *clientImpl) forceCloseLocked(quicConn quic.Connection) (quic.Connection, net.PacketConn) {
	if t.closed.Load() {
		return nil, nil
	}
	t.closed.Store(true)
	if t.onClose != nil {
		go t.onClose()
		t.onClose = nil
	}
	if quicConn == nil {
		quicConn = t.quicConn
	}
	if quicConn != nil && quicConn == t.quicConn {
		t.quicConn = nil
	}
	underConn := t.underConn
	t.underConn = nil
	t.udpIncomingPacketsMap.Range(func(key, value any) bool {
		if v, loaded := t.udpIncomingPacketsMap.LoadAndDelete(key); loaded {
			v.(*Packets).CloseProducer()
		}
		return true
	})
	return quicConn, underConn
}

func (t *clientImpl) Close() error {
	t.forceClose(nil, common.ErrClientClosed)
	return nil
}

func (t *clientImpl) DialContextWithDialer(ctx context.Context, metadata *protocol.Metadata, dialer netproxy.Dialer, dialFn common.DialFunc) (net.Conn, error) {
	if t.closed.Load() {
		return nil, common.ErrClientClosed
	}
	quicConn, err := t.getQuicConn(ctx, dialer, dialFn)
	if err != nil {
		return nil, err
	}
	stream, err := func() (stream net.Conn, err error) {
		defer func() {
			t.deferQuicConn(quicConn, err)
		}()
		buf := writeConnectBuf(metadata)
		defer pool.PutBuffer(buf)
		quicStream, err := quicConn.OpenStream()
		if err != nil {
			var streamLimitErr *quic.StreamLimitReachedError
			var streamLimitVal quic.StreamLimitReachedError
			if errors.As(err, &streamLimitErr) || errors.As(err, &streamLimitVal) {
				return nil, common.ErrTooManyOpenStreams
			}
			return nil, err
		}
		stream = common.NewSafeStreamConn(
			quicStream,
			quicConn.LocalAddr(),
			quicConn.RemoteAddr(),
			nil,
		)
		if _, err = stream.Write(buf); err != nil {
			_ = stream.Close()
			return nil, err
		}
		return stream, err
	}()
	if err != nil {
		return nil, err
	}

	return stream, nil
}

// writeConnectBuf writes the tuic connect command directly into a pooled buffer,
// avoiding intermediate NewAddress/NewConnect heap allocations.
// Wire format: [VER(1)] [TYPE(1)] [addr_type(1)] [addr(variable)] [port(2)]
func writeConnectBuf(metadata *protocol.Metadata) []byte {
	var addrLen int
	var addrType byte
	var addrBytes []byte

	switch metadata.Type {
	case protocol.MetadataTypeIPv6:
		addrType = AtypIPv6
		addrLen = net.IPv6len
		if metadata.CachedAddr.IsValid() {
			ip6 := metadata.CachedAddr.As16()
			addrBytes = ip6[:]
		} else {
			addrBytes = net.ParseIP(metadata.Hostname).To16()
		}
	case protocol.MetadataTypeDomain:
		addrType = AtypDomainName
		addrLen = 1 + len(metadata.Hostname)
	default: // protocol.MetadataTypeIPv4 and fallback
		addrType = AtypIPv4
		addrLen = net.IPv4len
		if metadata.CachedAddr.IsValid() {
			ip4 := metadata.CachedAddr.As4()
			addrBytes = ip4[:]
		} else {
			addrBytes = net.ParseIP(metadata.Hostname).To4()
		}
	}

	// Total: 2 (VER+TYPE) + 1 (addrType) + addrLen + 2 (port)
	totalLen := 2 + 1 + addrLen + 2
	buf := pool.GetBuffer(totalLen)
	buf[0] = Ver5
	buf[1] = byte(ConnectType)
	buf[2] = addrType
	if addrType == AtypDomainName {
		buf[3] = byte(len(metadata.Hostname))
		copy(buf[4:], metadata.Hostname)
	} else {
		copy(buf[3:], addrBytes)
	}
	binary.BigEndian.PutUint16(buf[3+addrLen:], metadata.Port)
	return buf
}

func (t *clientImpl) ListenPacketWithDialer(ctx context.Context, metadata *protocol.Metadata, dialer netproxy.Dialer, dialFn common.DialFunc) (*quicStreamPacketConn, error) {
	if t.closed.Load() {
		return nil, common.ErrClientClosed
	}
	quicConn, err := t.getQuicConn(ctx, dialer, dialFn)
	if err != nil {
		return nil, err
	}

	var connId uint16
	cap := 64
	if metadata.Port == 53 {
		cap = 1 // DNS: strictly 1-in-1-out
	}
	incomingPackets := NewPackets(cap)
	for {
		connId = 1 + uint16(fastrand.Intn(0xFFFF))
		_, loaded := t.udpIncomingPacketsMap.LoadOrStore(connId, incomingPackets)
		if !loaded {
			break
		}
	}
	if t.closed.Load() {
		t.udpIncomingPacketsMap.LoadAndDelete(connId)
		_ = incomingPackets.Close()
		return nil, common.ErrClientClosed
	}
	// targetAddrPort is parsed once here (H4) so net.Conn-form Write() does
	// not re-parse the target string per datagram.
	var targetAddrPort netip.AddrPort
	if metadata.CachedAddr.IsValid() {
		targetAddrPort = netip.AddrPortFrom(metadata.CachedAddr.Unmap(), metadata.Port)
	} else if metadata.Type != protocol.MetadataTypeDomain && C.CouldBeIP(metadata.Hostname) {
		if ap, perr := netip.ParseAddr(metadata.Hostname); perr == nil {
			targetAddrPort = netip.AddrPortFrom(ap.Unmap(), metadata.Port)
		}
	}
	pc := &quicStreamPacketConn{
		targetAddrPort:        targetAddrPort,
		connId:                connId,
		quicConn:              quicConn,
		incomingPackets:       incomingPackets,
		udpRelayMode:          t.UdpRelayMode,
		maxUdpRelayPacketSize: t.MaxUdpRelayPacketSize,
		client:                t,
		// deFraggers is lazily initialized on first fragmented packet.
	}
	return pc, nil
}

func (t *clientImpl) setOnClose(f func()) {
	t.onClose = f
}
