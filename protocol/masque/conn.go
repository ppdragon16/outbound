package masque

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
	quic "github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/http3"
	"github.com/daeuniverse/quic-go/quicvarint"
)

// tcpConn adapts an established HTTP/3 CONNECT stream to net.Conn.
type tcpConn struct {
	http3.RequestStream
	localAddr  net.Addr
	remoteAddr net.Addr

	// respOnce guards the lazy CONNECT-response validation performed by an
	// optimistic dial (see Client.DialContext). responseValidated is set when
	// the dial already read (and checked) the response, as the strict dial
	// does. cli is set for optimistic dials, so a proxy that rejected the
	// 0-RTT early data can be reacted to here.
	respOnce          sync.Once
	respErr           error
	responseValidated bool
	cli               *Client
	slot              *h3ConnSlot
	releaseSlotOnce   sync.Once
}

type connectReadError struct{ err error }

func (e *connectReadError) Error() string { return "masque: read CONNECT response: " + e.err.Error() }
func (e *connectReadError) Unwrap() error { return e.err }

// awaitConnectResponse validates the proxy's CONNECT response before any
// tunneled data is returned. A dial may be optimistic, in which case the
// response is still in flight when DialContext returns and the status is only
// known here: a rejected target surfaces as a read error rather than a dial
// error.
func (c *tcpConn) awaitConnectResponse() error {
	if c.responseValidated {
		return nil
	}
	c.respOnce.Do(func() {
		var statusCode int
		var status string
		var err error
		if sr, ok := c.RequestStream.(connectStatusReader); ok {
			statusCode, status, err = sr.ReadConnectStatus()
		} else {
			var rsp *http.Response
			rsp, err = c.RequestStream.ReadResponse()
			if err == nil {
				statusCode = rsp.StatusCode
				status = rsp.Status
			}
		}
		if err != nil {
			// A proxy that refuses the early data kills the connection; turn
			// 0-RTT off so the caller's next dial is a plain one instead of
			// hitting the same rejection again.
			if c.cli != nil {
				c.cli.abandonEarlyData(c.slot, err)
			}
			c.respErr = &connectReadError{err: err}
			return
		}
		if statusCode < 200 || statusCode > 299 {
			c.respErr = fmt.Errorf("masque: CONNECT rejected: %s", status)
		}
	})
	return c.respErr
}

func (c *tcpConn) Read(p []byte) (int, error) {
	if err := c.awaitConnectResponse(); err != nil {
		return 0, err
	}
	return c.RequestStream.Read(p)
}

func (c *tcpConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *tcpConn) RemoteAddr() net.Addr { return c.remoteAddr }

// CloseWrite implements netproxy.CloseWriter. A quic-stream Close closes
// only the write direction — it sends a FIN to the peer and leaves the
// read side open — so the CONNECT server observes a clean half-close
// instead of a hard stream cancel, and response data still flows back.
// Without it the relay falls back to a read deadline and the server-side
// stream hangs until its own idle timeout.
func (c *tcpConn) CloseWrite() error { return c.RequestStream.Close() }

// Close ends the tunnel for good. It aborts the stream (RESET_STREAM +
// STOP_SENDING) rather than half-closing it: a FIN would leave the relay on
// the proxy waiting for the *target* to close its side — many long-lived
// targets never do — so every LAN connection closed this way leaves a zombie
// stream holding a slot in the peer's incoming-stream limit until the whole
// QUIC connection dies. A caller that wants the half-close semantics (FIN,
// keep reading) has CloseWrite.
func (c *tcpConn) Close() error {
	c.CancelRead(0)
	c.CancelWrite(0)
	if c.cli != nil && c.slot != nil {
		c.releaseSlotOnce.Do(func() { c.cli.releaseSlot(c.slot) })
	}
	return nil
}

var _ net.Conn = (*tcpConn)(nil)
var _ netproxy.CloseWriter = (*tcpConn)(nil)

// datagramMsg is one received UDP datagram on its way from a flow's read pump
// to ReadFrom. data is the pooled http3 receive buffer (release it after
// copying the payload out); payload is the tunneled UDP payload view (context
// id stripped); addr is the flow's target, allocated once per flow.
type datagramReleaser interface {
	ReleaseDatagram([]byte)
}

type datagramMsg struct {
	data     []byte
	payload  []byte
	addr     *net.UDPAddr
	addrPort netip.AddrPort
	releaser datagramReleaser
	release  func([]byte)
}

type contextDatagramSender interface {
	SendDatagramWithContextID(contextID byte, b []byte) error
}

// udpFlow is one CONNECT-UDP stream bound to a fixed UDP target.
type udpFlow struct {
	target netip.AddrPort
	// udpAddr is the cached net.Addr for ReadFrom, so returning the source
	// address does not allocate.
	udpAddr *net.UDPAddr
	str     http3.RequestStream
	// releaser returns the pooled http3 receive buffer; nil when the http3
	// layer does not expose it. Storing the interface avoids a method-value
	// closure allocation per flow and per received datagram.
	releaser datagramReleaser
	// sendCtx sends a datagram prefixed with a context ID without allocating
	// or copying into an intermediate buffer when supported by http3.
	sendCtx contextDatagramSender

	client      *Client
	slot        *h3ConnSlot
	releaseOnce sync.Once

	datagramsDisabled atomic.Bool
	capsuleDisabled   bool
	settingsWatch     <-chan struct{} // checked under packetConn.writeMu
	capsuleScratch    [8]byte
}

// destroy fully closes the flow's stream in both directions. CancelWrite
// alone (RESET_STREAM on the send side) is not enough: the peer keeps its
// side open until it tears the flow down itself, so the stream would keep
// occupying a slot in the peer's incoming-stream limit for the rest of the
// connection - one leaked DNS query at a time, until every dial blocks on
// the exhausted limit. CancelRead sends STOP_SENDING, which makes the peer
// reset its send side too and completes the stream.
func (f *udpFlow) destroy() {
	f.str.CancelRead(0)
	f.str.CancelWrite(0)
	if f.client != nil && f.slot != nil {
		f.releaseOnce.Do(func() { f.client.releaseSlot(f.slot) })
	}
}

func (f *udpFlow) releaseBuf(b []byte) {
	if f.releaser != nil {
		f.releaser.ReleaseDatagram(b)
	}
}

// datagramPayloadBudget computes the exact UDP payload budget for an RFC 9298
// CONNECT-UDP datagram given QUIC's DatagramTooLargeError.MaxDataLen, taking
// the variable-length quarter_stream_id (StreamID/4) and 1-byte context ID 0
// into account.
func datagramPayloadBudget(str http3.RequestStream, maxDataLen int64) int {
	qidLen := 1
	if str != nil && str.StreamID() >= 0 {
		qidLen = quicvarint.Len(uint64(str.StreamID() / 4))
	}
	budget := maxDataLen - int64(qidLen) - 1
	if budget < 0 {
		return 0
	}
	return int(budget)
}

// IsDatagramDisabledErr reports whether err indicates that QUIC or HTTP/3
// datagrams were not negotiated or are disabled on the connection/stream.
func IsDatagramDisabledErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "datagram support disabled") ||
		strings.Contains(msg, "did not enable datagrams") ||
		strings.Contains(msg, "missing quic datagram support")
}

// openFlow establishes a CONNECT-UDP tunnel toward raddr.
func (c *Client) openFlow(ctx context.Context, raddr netip.AddrPort) (*udpFlow, error) {
	str, rsp, slot, err := c.openConnectStream(ctx, "CONNECT-UDP", func() *http.Request {
		return &http.Request{
			Method: http.MethodConnect,
			Proto:  connectUDPProtocol,
			URL: &url.URL{
				Scheme: "https",
				Host:   c.authority,
				Path:   udpPath(raddr.Addr().String(), int(raddr.Port())),
			},
			Host:   c.authority,
			Header: c.connectUDPHeader,
		}
	})
	if err != nil {
		return nil, err
	}
	if rsp.StatusCode < 200 || rsp.StatusCode > 299 {
		str.CancelRead(0)
		str.CancelWrite(0)
		c.releaseSlot(slot)
		return nil, fmt.Errorf("masque: CONNECT-UDP rejected: %s", rsp.Status)
	}
	flow := &udpFlow{
		target:          raddr,
		udpAddr:         net.UDPAddrFromAddrPort(raddr),
		str:             str,
		client:          c,
		slot:            slot,
		capsuleDisabled: !CapsuleProtocolEnabled(rsp.Header.Values("Capsule-Protocol")),
	}
	// The http3 layer hands out pooled receive buffers without exposing the
	// release on its interface; use it when the concrete stream has it.
	if r, ok := str.(datagramReleaser); ok {
		flow.releaser = r
	}
	if sc, ok := str.(contextDatagramSender); ok {
		flow.sendCtx = sc
	}
	if slot != nil && slot.qconn != nil && !slot.qconn.ConnectionState().SupportsDatagrams {
		flow.datagramsDisabled.Store(true)
	} else if slot != nil && slot.h3conn != nil {
		ch := slot.h3conn.ReceivedSettings()
		select {
		case <-ch:
			if st := slot.h3conn.Settings(); st != nil && !st.EnableDatagrams {
				flow.datagramsDisabled.Store(true)
			}
		default:
			flow.settingsWatch = ch
		}
	}
	return flow, nil
}

type masqueWriteReq struct {
	flow    *udpFlow
	buf     []byte // pooled buffer owned by writer after handoff
	payload []byte
	res     chan error
}

// packetConn multiplexes UDP targets onto CONNECT-UDP streams of the shared
// H3 connection.
type packetConn struct {
	client *Client

	mu     sync.Mutex
	flows  map[netip.AddrPort]*udpFlow
	closed bool
	flowWG sync.WaitGroup

	readCh chan datagramMsg
	ctx    context.Context
	cancel context.CancelFunc

	readDeadline  protocol.Deadline
	writeDeadline atomic.Int64

	// Write path state, guarded by writeMu: one timer, one result channel, and
	// a lazily-started persistent writer goroutine so deadlined UDP sends
	// never spawn a goroutine per datagram.
	writeMu sync.Mutex
	wtimer  *time.Timer
	wres    chan error
	wreqCh  chan masqueWriteReq
}

func (pc *packetConn) ensureWriterLocked() (chan masqueWriteReq, error) {
	if pc.wreqCh != nil {
		return pc.wreqCh, nil
	}
	pc.mu.Lock()
	if pc.closed {
		pc.mu.Unlock()
		return nil, errMasqueClosed
	}
	pc.mu.Unlock()
	ch := make(chan masqueWriteReq)
	pc.wreqCh = ch
	go func() {
		for {
			if pc.ctx.Err() != nil {
				return
			}
			select {
			case req := <-ch:
				if pc.ctx.Err() != nil {
					if req.buf != nil {
						pool.PutBuffer(req.buf)
					}
					req.res <- errMasqueClosed
					return
				}
				err := req.flow.str.SendDatagram(req.payload)
				if req.buf != nil {
					pool.PutBuffer(req.buf)
				}
				req.res <- err
			case <-pc.ctx.Done():
				return
			}
		}
	}()
	return ch, nil
}

var _ net.PacketConn = (*packetConn)(nil)

func (pc *packetConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, _, err := pc.read(p)
	if err != nil {
		return 0, nil, err
	}
	return n, addr, nil
}

// ReadFromAddrPort is the allocation-free form of ReadFrom.
func (pc *packetConn) ReadFromAddrPort(p []byte) (int, netip.AddrPort, error) {
	n, addr, ap, err := pc.read(p)
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	if !ap.IsValid() && addr != nil {
		ap = addr.AddrPort()
	}
	return n, ap, nil
}

func (pc *packetConn) read(p []byte) (int, *net.UDPAddr, netip.AddrPort, error) {
	if pc.ctx.Err() != nil {
		return 0, nil, netip.AddrPort{}, errMasqueClosed
	}
	dlCh := pc.readDeadline.Wait()
	select {
	case <-dlCh:
		return 0, nil, netip.AddrPort{}, os.ErrDeadlineExceeded
	default:
	}
	deliver := func(pkt datagramMsg, ok bool) (int, *net.UDPAddr, netip.AddrPort, error) {
		if !ok {
			return 0, nil, netip.AddrPort{}, errMasqueClosed
		}
		if len(pkt.payload) > len(p) {
			if pkt.releaser != nil {
				pkt.releaser.ReleaseDatagram(pkt.data)
			} else if pkt.release != nil {
				pkt.release(pkt.data)
			}
			return 0, nil, netip.AddrPort{}, netproxy.DatagramDropped(io.ErrShortBuffer)
		}
		n := copy(p, pkt.payload)
		if pkt.releaser != nil {
			pkt.releaser.ReleaseDatagram(pkt.data)
		} else if pkt.release != nil {
			pkt.release(pkt.data)
		}
		return n, pkt.addr, pkt.addrPort, nil
	}
	// Fast path: deliver an already-queued datagram without entering the multi-case select.
	select {
	case pkt, ok := <-pc.readCh:
		return deliver(pkt, ok)
	default:
	}
	select {
	case pkt, ok := <-pc.readCh:
		return deliver(pkt, ok)
	case <-dlCh:
		return 0, nil, netip.AddrPort{}, os.ErrDeadlineExceeded
	case <-pc.ctx.Done():
		// Close cancels ctx rather than closing readCh (concurrent flowReadLoop
		// senders would panic on a closed channel), so wake the reader here.
		return 0, nil, netip.AddrPort{}, errMasqueClosed
	}
}

// stopAndDrain makes a reused timer safe to Reset: one that already fired
// must have its value drained first.
func stopAndDrain(t *time.Timer) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
}

func (pc *packetConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	ap, err := protocol.ToAddrPort(addr)
	if err != nil {
		return 0, netproxy.DatagramDropped(fmt.Errorf("masque: %w", err))
	}
	return pc.WriteToAddrPort(p, ap)
}

// sendCapsule encodes and writes one UDP payload as an RFC 9297 DATAGRAM
// capsule on flow's request stream. Callers must hold pc.writeMu. It returns
// attempted=true once WriteDatagramCapsule has been invoked (so any error,
// including write timeout, may have left partial bytes on the stream or marked
// it writeBroken).
func (pc *packetConn) sendCapsule(flow *udpFlow, p []byte, deadlineNano int64) (attempted bool, err error) {
	if deadlineNano != 0 {
		if time.Until(time.Unix(0, deadlineNano)) <= 0 {
			return false, os.ErrDeadlineExceeded
		}
		_ = flow.str.SetWriteDeadline(time.Unix(0, deadlineNano))
		defer flow.str.SetWriteDeadline(time.Time{})
		return true, WriteDatagramCapsule(flow.str, p)
	}
	return true, WriteDatagramCapsule(flow.str, p)
}

func (pc *packetConn) writeCapsuleFlow(flow *udpFlow, p []byte, deadlineNano int64) error {
	attempted, err := pc.sendCapsule(flow, p, deadlineNano)
	if err == nil {
		return nil
	}
	if attempted {
		pc.dropFlow(flow)
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return os.ErrDeadlineExceeded
	}
	return fmt.Errorf("masque: send datagram capsule: %w", err)
}

// WriteToAddrPort is the allocation-free form of WriteTo.
func (pc *packetConn) WriteToAddrPort(p []byte, addr netip.AddrPort) (int, error) {
	capsuleFallback := pc.client != nil && pc.client.capsuleFallback
	if capsuleFallback {
		if len(p) > maxUDPPayloadSize {
			return 0, netproxy.DatagramDropped(fmt.Errorf("masque: datagram exceeds %d bytes: %w", maxUDPPayloadSize, io.ErrShortBuffer))
		}
	} else if len(p) > maxDatagramSize {
		return 0, netproxy.DatagramDropped(fmt.Errorf("masque: datagram exceeds %d bytes: %w", maxDatagramSize, io.ErrShortBuffer))
	}
	unmapped := addr.Addr().Unmap()
	if !unmapped.IsValid() {
		return 0, netproxy.DatagramDropped(errors.New("masque: invalid UDP destination address"))
	}
	addr = netip.AddrPortFrom(unmapped, addr.Port())
	pc.writeMu.Lock()
	defer pc.writeMu.Unlock()

	if pc.ctx.Err() != nil {
		return 0, errMasqueClosed
	}
	d := pc.writeDeadline.Load()
	if d != 0 && time.Until(time.Unix(0, d)) <= 0 {
		return 0, os.ErrDeadlineExceeded
	}

	flow, err := pc.flow(addr)
	if err != nil {
		return 0, err
	}
	// Reload deadline after potentially blocking flow establishment.
	d = pc.writeDeadline.Load()

	if flow.settingsWatch != nil {
		select {
		case <-flow.settingsWatch:
			flow.settingsWatch = nil
			if flow.slot != nil && flow.slot.h3conn != nil {
				if st := flow.slot.h3conn.Settings(); st != nil && !st.EnableDatagrams {
					flow.datagramsDisabled.Store(true)
				}
			}
		default:
		}
	}

	// Oversized payloads with capsule fallback opted in, or flows whose peer
	// disabled QUIC/H3 datagrams, bypass QUIC datagrams directly.
	if flow.datagramsDisabled.Load() {
		if flow.capsuleDisabled {
			pc.dropFlow(flow)
			return 0, errors.New("masque: peer disabled datagrams and capsules")
		}
		if err := pc.writeCapsuleFlow(flow, p, d); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	if capsuleFallback && len(p) > maxDatagramSize {
		if flow.capsuleDisabled {
			return 0, netproxy.DatagramDropped(fmt.Errorf("masque: datagram exceeds %d bytes and peer did not enable capsules: %w", maxDatagramSize, io.ErrShortBuffer))
		}
		if err := pc.writeCapsuleFlow(flow, p, d); err != nil {
			return 0, err
		}
		return len(p), nil
	}

	// RFC 9298 section 4: HTTP datagram payload = context id + UDP payload.
	// Send without a deadline inline using the zero-copy context-ID fast path
	// when available; with a deadline, copy into a pooled buffer owned by the
	// persistent writer goroutine so timeouts never race on caller memory.
	var sendErr error
	if d == 0 {
		if flow.sendCtx != nil {
			sendErr = flow.sendCtx.SendDatagramWithContextID(0, p)
		} else {
			buf := pool.GetBuffer(1 + len(p))
			buf[0] = 0
			copy(buf[1:], p)
			sendErr = flow.str.SendDatagram(buf[:1+len(p)])
			pool.PutBuffer(buf)
		}
	} else {
		rem := time.Until(time.Unix(0, d))
		if rem <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		reqCh, werr := pc.ensureWriterLocked()
		if werr != nil {
			return 0, werr
		}
		if pc.wtimer == nil {
			pc.wtimer = time.NewTimer(rem)
		} else {
			stopAndDrain(pc.wtimer)
			pc.wtimer.Reset(rem)
		}
		timeout := pc.wtimer.C
		defer stopAndDrain(pc.wtimer)
		if pc.wres == nil {
			pc.wres = make(chan error, 1)
		}
		res := pc.wres
		buf := pool.GetBuffer(1 + len(p))
		buf[0] = 0
		copy(buf[1:], p)
		req := masqueWriteReq{flow: flow, buf: buf, payload: buf[:1+len(p)], res: res}
		select {
		case reqCh <- req:
			select {
			case err := <-res:
				sendErr = err
			case <-timeout:
				sendErr = os.ErrDeadlineExceeded
				// The writer goroutine still owns buf and res; force the next
				// write onto a fresh result channel instead of racing it.
				pc.wres = nil
			case <-pc.ctx.Done():
				sendErr = errMasqueClosed
				pc.wres = nil
			}
		case <-timeout:
			pool.PutBuffer(buf)
			sendErr = os.ErrDeadlineExceeded
		case <-pc.ctx.Done():
			pool.PutBuffer(buf)
			sendErr = errMasqueClosed
		}
	}
	if sendErr == nil {
		return len(p), nil
	}
	if IsDatagramDisabledErr(sendErr) {
		flow.datagramsDisabled.Store(true)
		if flow.capsuleDisabled {
			pc.dropFlow(flow)
			return 0, fmt.Errorf("masque: send datagram: %w", sendErr)
		}
		if err := pc.writeCapsuleFlow(flow, p, d); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	var tooLarge *quic.DatagramTooLargeError
	if errors.As(sendErr, &tooLarge) {
		if capsuleFallback && !flow.capsuleDisabled {
			if err := pc.writeCapsuleFlow(flow, p, d); err != nil {
				return 0, err
			}
			return len(p), nil
		}
		// Transient oversized datagram before PMTUD converges: drop only this
		// packet without tearing down the healthy CONNECT-UDP flow.
		return 0, netproxy.DatagramDropped(fmt.Errorf("masque: datagram of %d bytes exceeds the tunnel budget of %d bytes (budget grows as QUIC path MTU discovery completes; measure the path before raising the link's mtu=): %w", len(p), datagramPayloadBudget(flow.str, tooLarge.MaxDataLen), io.ErrShortBuffer))
	}
	if errors.Is(sendErr, os.ErrDeadlineExceeded) {
		return 0, sendErr
	}
	pc.dropFlow(flow)
	if errors.Is(sendErr, errMasqueClosed) {
		return 0, sendErr
	}
	return 0, fmt.Errorf("masque: send datagram: %w", sendErr)
}

// flow returns (and lazily establishes) the CONNECT-UDP stream for raddr.
// Called with writeMu held.
func (pc *packetConn) flow(raddr netip.AddrPort) (*udpFlow, error) {
	pc.mu.Lock()
	if pc.closed {
		pc.mu.Unlock()
		return nil, errMasqueClosed
	}
	if f, ok := pc.flows[raddr]; ok {
		pc.mu.Unlock()
		return f, nil
	}
	if len(pc.flows) >= maxUDPFlows {
		pc.mu.Unlock()
		return nil, fmt.Errorf("masque: too many UDP flows (%d)", maxUDPFlows)
	}
	pc.mu.Unlock()

	openCtx := pc.ctx
	var cancelOpen context.CancelFunc
	if d := pc.writeDeadline.Load(); d != 0 {
		openCtx, cancelOpen = context.WithDeadline(pc.ctx, time.Unix(0, d))
		defer cancelOpen()
	}
	flow, err := pc.client.openFlow(openCtx, raddr)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, os.ErrDeadlineExceeded
		}
		return nil, err
	}

	pc.mu.Lock()
	if pc.closed {
		pc.mu.Unlock()
		flow.destroy()
		return nil, errMasqueClosed
	}
	if existing, ok := pc.flows[raddr]; ok { // raced with a concurrent open
		pc.mu.Unlock()
		flow.destroy()
		return existing, nil
	}
	dgramDisabled := flow.datagramsDisabled.Load()
	pc.flows[raddr] = flow
	if dgramDisabled {
		pc.flowWG.Add(1)
	} else {
		pc.flowWG.Add(2)
	}
	pc.mu.Unlock()

	if !dgramDisabled {
		go pc.flowReadLoop(flow)
	}
	go pc.flowCapsuleReadLoop(flow)
	return flow, nil
}

// flowCapsuleReadLoop reads RFC 9297 DATAGRAM capsules on flow's CONNECT-UDP
// stream without allocating an idle bufio.Reader. Any stream or framing error
// (including EOF, since closing the CONNECT-UDP stream closes the tunnel per
// RFC 9297 §3.4 / RFC 9298 §3.5) tears down the flow so resources are never
// leaked.
func (pc *packetConn) flowCapsuleReadLoop(flow *udpFlow) {
	defer pc.flowWG.Done()
	for {
		rawBuf, payload, err := ReadDatagramCapsuleScratch(flow.str, &flow.capsuleScratch)
		if err != nil {
			pc.dropFlow(flow)
			return
		}
		msg := datagramMsg{
			data:     rawBuf,
			payload:  payload,
			addr:     flow.udpAddr,
			addrPort: flow.target,
			release:  pool.PutBuffer,
		}
		select {
		case pc.readCh <- msg:
		case <-pc.ctx.Done():
			pool.PutBuffer(rawBuf)
			return
		}
	}
}

// flowReadLoop pumps HTTP datagrams from one CONNECT-UDP stream.
func (pc *packetConn) flowReadLoop(flow *udpFlow) {
	defer pc.flowWG.Done()
	// Bind ReceiveDatagram to both pc.ctx and the flow stream's own context so
	// server-side stream teardown immediately unblocks ReceiveDatagram and
	// reclaims pc.flows + http3.connection.streams entries instead of leaking
	// until pc.Close().
	fctx, cancel := context.WithCancel(pc.ctx)
	defer cancel()
	stop := context.AfterFunc(flow.str.Context(), cancel)
	defer stop()
	for {
		buf, err := flow.str.ReceiveDatagram(fctx)
		if err != nil {
			if IsDatagramDisabledErr(err) {
				flow.datagramsDisabled.Store(true)
				if flow.capsuleDisabled {
					pc.dropFlow(flow)
				}
				return
			}
			pc.dropFlow(flow)
			return
		}
		contextID, consumed, err := quicvarint.Parse(buf)
		if err != nil {
			flow.releaseBuf(buf)
			pc.dropFlow(flow)
			return
		}
		if contextID != 0 || len(buf) == consumed {
			// Unknown context (RFC 9298: drop, not fail) or empty payload.
			flow.releaseBuf(buf)
			continue
		}
		// Hand the pooled buffer to the reader, who releases it after copying
		// the payload out; nothing on this path allocates.
		msg := datagramMsg{data: buf, payload: buf[consumed:], addr: flow.udpAddr, addrPort: flow.target, releaser: flow.releaser}
		select {
		case pc.readCh <- msg:
		case <-pc.ctx.Done():
			flow.releaseBuf(buf)
			return
		}
	}
}

func (pc *packetConn) dropFlow(flow *udpFlow) {
	pc.mu.Lock()
	cur, ok := pc.flows[flow.target]
	if ok && cur == flow {
		delete(pc.flows, flow.target)
	} else {
		ok = false
	}
	pc.mu.Unlock()
	if ok {
		flow.destroy()
	}
}

func (pc *packetConn) LocalAddr() net.Addr { return emptyUDPAddr }

func (pc *packetConn) SetDeadline(t time.Time) error {
	pc.SetReadDeadline(t)
	pc.SetWriteDeadline(t)
	return nil
}

func (pc *packetConn) SetReadDeadline(t time.Time) error {
	pc.readDeadline.Set(t)
	return nil
}

func (pc *packetConn) SetWriteDeadline(t time.Time) error {
	pc.writeDeadline.Store(common.DeadlineUnixNano(t))
	return nil
}

func (pc *packetConn) Close() error {
	pc.mu.Lock()
	if pc.closed {
		pc.mu.Unlock()
		return nil
	}
	pc.closed = true
	flows := make([]*udpFlow, 0, len(pc.flows))
	for _, f := range pc.flows {
		flows = append(flows, f)
	}
	clear(pc.flows)
	pc.flows = nil
	pc.mu.Unlock()

	// Stop any armed read deadline timer and cancel ctx first so any
	// flowReadLoop blocked on readCh or ReceiveDatagram exits without ever
	// hitting a closed channel.
	pc.readDeadline.Close()
	pc.cancel()
	for _, f := range flows {
		f.destroy()
	}
	pc.flowWG.Wait()

	// All producers have exited: drain any remaining buffered datagrams and
	// return their pooled http3 buffers.
	for {
		select {
		case msg := <-pc.readCh:
			if msg.releaser != nil {
				msg.releaser.ReleaseDatagram(msg.data)
			} else if msg.release != nil {
				msg.release(msg.data)
			}
		default:
			return nil
		}
	}
}

var errMasqueClosed = errors.New("masque: packet conn closed")
