package netstack

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/pool"
)

type wirePair struct {
	a, b *Stack
	mu   sync.Mutex
	drop int // percent
	dup  int // percent
	reo  int // percent
	rng  *mrand.Rand
	done chan struct{}
}

func newWirePair(t *testing.T, v4a, v6a, v4b, v6b string, mtu, dropPct, dupPct, reoPct int) *wirePair {
	t.Helper()
	wp := &wirePair{
		drop: dropPct,
		dup:  dupPct,
		reo:  reoPct,
		rng:  mrand.New(mrand.NewPCG(12345, 67890)),
		done: make(chan struct{}),
	}
	chToB := make(chan []byte, 4096)
	chToA := make(chan []byte, 4096)
	send := func(ch chan []byte) func([]byte) error {
		return func(pkt []byte) error {
			cp := make([]byte, len(pkt))
			copy(cp, pkt)
			wp.mu.Lock()
			drop := wp.drop > 0 && wp.rng.IntN(100) < wp.drop
			dup := wp.dup > 0 && wp.rng.IntN(100) < wp.dup
			reo := wp.reo > 0 && wp.rng.IntN(100) < wp.reo
			reoDelay := time.Duration(5+wp.rng.IntN(15)) * time.Millisecond
			wp.mu.Unlock()
			if drop {
				return nil
			}
			deliver := func(p []byte) {
				select {
				case <-wp.done:
				case ch <- p:
				default:
				}
			}
			if reo {
				go func() {
					time.Sleep(reoDelay)
					deliver(cp)
				}()
			} else {
				deliver(cp)
			}
			if dup {
				cp2 := make([]byte, len(cp))
				copy(cp2, cp)
				go func() {
					time.Sleep(2 * time.Millisecond)
					deliver(cp2)
				}()
			}
			return nil
		}
	}
	var addrsA, addrsB []netip.Prefix
	if v4a != "" {
		addrsA = append(addrsA, netip.MustParsePrefix(v4a))
	}
	if v6a != "" {
		addrsA = append(addrsA, netip.MustParsePrefix(v6a))
	}
	if v4b != "" {
		addrsB = append(addrsB, netip.MustParsePrefix(v4b))
	}
	if v6b != "" {
		addrsB = append(addrsB, netip.MustParsePrefix(v6b))
	}
	var err error
	wp.a, err = NewStack(StackConfig{LocalAddresses: addrsA, MTU: mtu, SendPacket: send(chToB)})
	if err != nil {
		t.Fatalf("NewStack A: %v", err)
	}
	wp.b, err = NewStack(StackConfig{LocalAddresses: addrsB, MTU: mtu, SendPacket: send(chToA)})
	if err != nil {
		t.Fatalf("NewStack B: %v", err)
	}
	startPipe := func(dst *Stack, ch chan []byte) {
		go func() {
			for {
				select {
				case <-wp.done:
					return
				case pkt := <-ch:
					dst.DeliverPacket(pkt)
				}
			}
		}()
	}
	startPipe(wp.b, chToB)
	startPipe(wp.a, chToA)
	t.Cleanup(func() {
		close(wp.done)
		_ = wp.a.Close()
		_ = wp.b.Close()
	})
	return wp
}

func TestUDPAndIPv6ZeroChecksum(t *testing.T) {
	wp := newWirePair(t, "10.0.0.1/32", "fd00::1/128", "10.0.0.2/32", "fd00::2/128", 1408, 0, 0, 0)
	ua, err := wp.a.ListenUDP()
	if err != nil {
		t.Fatal(err)
	}
	defer ua.Close()
	ub, err := wp.b.ListenUDP()
	if err != nil {
		t.Fatal(err)
	}
	defer ub.Close()

	// Echo IPv4 & IPv6 via AddrPort fast path.
	for _, dstIP := range []string{"10.0.0.2", "fd00::2"} {
		dst := netip.AddrPortFrom(netip.MustParseAddr(dstIP), ub.port)
		msg := []byte("hello-" + dstIP)
		if _, err := ua.WriteToAddrPort(msg, dst); err != nil {
			t.Fatalf("WriteToAddrPort %s: %v", dstIP, err)
		}
		buf := make([]byte, 2048)
		_ = ub.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, from, err := ub.ReadFromAddrPort(buf)
		if err != nil {
			t.Fatalf("ReadFromAddrPort %s: %v", dstIP, err)
		}
		if string(buf[:n]) != string(msg) {
			t.Fatalf("got %q want %q", buf[:n], msg)
		}
		if _, err := ub.WriteToAddrPort(buf[:n], from); err != nil {
			t.Fatalf("echo write %s: %v", dstIP, err)
		}
		_ = ua.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err = ua.ReadFromAddrPort(buf)
		if err != nil || string(buf[:n]) != string(msg) {
			t.Fatalf("echo read %s: n=%d err=%v data=%q", dstIP, n, err, buf[:n])
		}
	}

	// Verify IPv6 UDP with zero checksum is dropped (RFC 8200).
	pkt := make([]byte, ipv6HeaderLen+udpHeaderLen+4)
	wp.a.buildIPHeader(pkt, netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2"), ipProtoUDP, udpHeaderLen+4, false)
	udp := pkt[ipv6HeaderLen:]
	binary.BigEndian.PutUint16(udp[0:2], ua.port)
	binary.BigEndian.PutUint16(udp[2:4], ub.port)
	binary.BigEndian.PutUint16(udp[4:6], udpHeaderLen+4)
	udp[6], udp[7] = 0, 0
	copy(udp[8:], "zero")
	wp.b.DeliverPacket(pkt)
	_ = ub.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	buf := make([]byte, 64)
	if n, _, err := ub.ReadFromAddrPort(buf); err == nil {
		t.Fatalf("expected IPv6 zero-checksum UDP packet to be dropped, got %q", buf[:n])
	}
}

func TestTCPTransferAndHalfClose(t *testing.T) {
	wp := newWirePair(t, "10.0.0.1/32", "fd00::1/128", "10.0.0.2/32", "fd00::2/128", 1408, 0, 0, 0)
	ln, err := wp.b.ListenTCP(8080)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	const payloadSize = 4 << 20 // 4 MiB
	payload := make([]byte, payloadSize)
	_, _ = rand.Read(payload)

	for _, ip := range []string{"10.0.0.2", "fd00::2"} {
		t.Run(ip, func(t *testing.T) {
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				sc, err := ln.Accept()
				if err != nil {
					t.Errorf("Accept: %v", err)
					return
				}
				defer sc.Close()
				_, _ = io.Copy(sc, sc)
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cc, err := wp.a.DialTCP(ctx, netip.AddrPortFrom(netip.MustParseAddr(ip), 8080))
			if err != nil {
				t.Fatalf("DialTCP %s: %v", ip, err)
			}
			defer cc.Close()

			errCh := make(chan error, 1)
			go func() {
				if _, err := cc.Write(payload); err != nil {
					errCh <- err
					return
				}
				errCh <- cc.CloseWrite()
			}()

			got, err := io.ReadAll(cc)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if werr := <-errCh; werr != nil {
				t.Fatalf("Write/CloseWrite: %v", werr)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("payload mismatch: got %d bytes want %d bytes", len(got), len(payload))
			}
			wg.Wait()
		})
	}
}

func TestTCPLossyReorderedDuplicated(t *testing.T) {
	// 5% drop + 5% reorder + 2% duplicate.
	wp := newWirePair(t, "10.0.0.1/32", "", "10.0.0.2/32", "", 1408, 5, 2, 5)
	ln, err := wp.b.ListenTCP(9090)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	const payloadSize = 256 << 10 // 256 KiB
	payload := make([]byte, payloadSize)
	_, _ = rand.Read(payload)

	done := make(chan struct{})
	go func() {
		defer close(done)
		sc, err := ln.Accept()
		if err != nil {
			t.Errorf("Accept: %v", err)
			return
		}
		defer sc.Close()
		_, _ = io.Copy(sc, sc)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cc, err := wp.a.DialTCP(ctx, netip.AddrPortFrom(netip.MustParseAddr("10.0.0.2"), 9090))
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer cc.Close()

	errCh := make(chan error, 1)
	go func() {
		if _, err := cc.Write(payload); err != nil {
			errCh <- err
			return
		}
		errCh <- cc.CloseWrite()
	}()

	got, err := io.ReadAll(cc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("Write/CloseWrite: %v", werr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("lossy payload mismatch: got %d want %d", len(got), len(payload))
	}
	<-done
}

func TestTCPDialCancelAndICMPEcho(t *testing.T) {
	var replies [][]byte
	var mu sync.Mutex
	s, err := NewStack(StackConfig{
		LocalAddresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")},
		MTU:            1408,
		SendPacket: func(pkt []byte) error {
			cp := make([]byte, len(pkt))
			copy(cp, pkt)
			mu.Lock()
			replies = append(replies, cp)
			mu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Test dial context cancellation.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := s.DialTCP(ctx, netip.MustParseAddrPort("10.0.0.99:443")); err == nil {
		t.Fatal("expected dial timeout error")
	}

	// Test ICMPv4 echo request -> reply.
	req := make([]byte, ipv4HeaderLen+8+4)
	s.buildIPHeader(req, netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.1"), ipProtoICMP, 12, false)
	icmp := req[ipv4HeaderLen:]
	icmp[0] = 8 // Echo Request
	copy(icmp[8:], "ping")
	binary.BigEndian.PutUint16(icmp[2:4], checksumFinish(checksumAdd(0, icmp)))
	mu.Lock()
	replies = nil
	mu.Unlock()
	s.DeliverPacket(req)

	mu.Lock()
	defer mu.Unlock()
	if len(replies) != 1 {
		t.Fatalf("expected 1 ICMP echo reply, got %d", len(replies))
	}
	if replies[0][ipv4HeaderLen] != 0 || string(replies[0][ipv4HeaderLen+8:]) != "ping" {
		t.Fatalf("unexpected ICMP echo reply: %x", replies[0])
	}
}

func TestTCPSACKMultiOptionNoPanicAndEphemeralListeners(t *testing.T) {
	// Two SACK options carrying 3 blocks each in a 40-byte TCP option slice
	// must be capped at tcpMaxSACKBlocks (4) without panicking.
	opts := make([]byte, 0, 56)
	for i := range uint32(2) {
		opts = append(opts, tcpOptSACK, 26)
		for b := range uint32(3) {
			var pair [8]byte
			start := 1000 + i*100 + b*10
			binary.BigEndian.PutUint32(pair[0:4], start)
			binary.BigEndian.PutUint32(pair[4:8], start+5)
			opts = append(opts, pair[:]...)
		}
	}
	parsed := parseTCPOptions(opts)
	if parsed.numSACK != tcpMaxSACKBlocks {
		t.Fatalf("parsed.numSACK = %d, want %d", parsed.numSACK, tcpMaxSACKBlocks)
	}

	// ListenTCP(0) must allocate distinct TCP ports without colliding with existing listeners.
	wp := newWirePair(t, "10.0.0.1/32", "", "10.0.0.2/32", "", 1408, 0, 0, 0)
	l1, err := wp.a.ListenTCP(0)
	if err != nil {
		t.Fatalf("first ListenTCP(0): %v", err)
	}
	defer l1.Close()
	l2, err := wp.a.ListenTCP(0)
	if err != nil {
		t.Fatalf("second ListenTCP(0): %v", err)
	}
	defer l2.Close()
	if l1.port == l2.port {
		t.Fatalf("expected distinct ephemeral TCP ports, both got %d", l1.port)
	}

	// Verify PMTUD retransmit splits oversized segment cleanly.
	ln, err := wp.b.ListenTCP(7070)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc, err := ln.Accept()
		if err != nil {
			return
		}
		defer sc.Close()
		_, _ = io.Copy(io.Discard, sc)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cc, err := wp.a.DialTCP(ctx, netip.MustParseAddrPort("10.0.0.2:7070"))
	if err != nil {
		t.Fatal(err)
	}
	cc.mu.Lock()
	raw := pool.GetBuffer(1300)
	cc.unacked = append(cc.unacked, tcpSegOut{seq: cc.sndNxt, endSeq: cc.sndNxt + 1300, flags: tcpFlagACK, data: raw, sentAt: time.Now()})
	cc.sndNxt += 1300
	cc.pathMTU = 1200
	cc.updateEffMSSLocked()
	pkt := cc.retransmitHeadLocked(time.Now())
	segCount := len(cc.unacked)
	cc.mu.Unlock()
	if pkt != nil {
		defer pool.PutBuffer(pkt)
	}
	if pkt == nil || len(pkt) > 1200 || segCount != 2 {
		t.Fatalf("PMTUD split failed: pkt=%v segCount=%d", len(pkt), segCount)
	}
	cc.abort(nil)
	<-done
}

func TestNetstackCloseDeadlinesPartialACKAndWrap(t *testing.T) {
	wp := newWirePair(t, "10.0.0.1/32", "", "10.0.0.2/32", "", DefaultMTU, 0, 0, 0)

	ln, err := wp.b.ListenTCP(7171)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvDone := make(chan struct{})
	var srvConn net.Conn
	go func() {
		defer close(srvDone)
		c, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		srvConn = c
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cc, err := wp.a.DialTCP(ctx, netip.MustParseAddrPort("10.0.0.2:7171"))
	if err != nil {
		t.Fatal(err)
	}
	<-srvDone
	if srvConn != nil {
		defer srvConn.Close()
	}

	// Expired deadline returns os.ErrDeadlineExceeded immediately (including Write(nil)).
	past := time.Now().Add(-time.Second)
	_ = cc.SetDeadline(past)
	var buf [8]byte
	if _, err := cc.Read(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("TCP Read expired deadline = %v, want os.ErrDeadlineExceeded", err)
	}
	if _, err := cc.Write(nil); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("TCP Write(nil) expired deadline = %v, want os.ErrDeadlineExceeded", err)
	}
	_ = cc.SetDeadline(time.Time{})

	// UDP expired deadline returns os.ErrDeadlineExceeded immediately.
	uc, err := wp.a.ListenUDP()
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	_ = uc.SetReadDeadline(past)
	if _, _, err := uc.ReadFromAddrPort(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("UDP ReadFromAddrPort expired deadline = %v, want os.ErrDeadlineExceeded", err)
	}

	// Partial ACK advances off while keeping original pooled buffer head intact.
	cc.mu.Lock()
	raw := pool.GetBuffer(1000)
	copy(raw[:4], "test")
	startSeq := cc.sndNxt
	cc.unacked = append(cc.unacked, tcpSegOut{seq: startSeq, endSeq: startSeq + 1000, flags: tcpFlagACK, data: raw, sentAt: time.Now()})
	cc.sndNxt += 1000
	cc.processACKLocked(parsedTCPSeg{seq: cc.rcvNxt, ack: startSeq + 400, flags: tcpFlagACK, win: 1000}, time.Now())
	if len(cc.unacked) != 1 || cc.unacked[0].off != 400 || len(cc.unacked[0].rem()) != 600 || len(cc.unacked[0].data) != 1000 {
		cc.mu.Unlock()
		t.Fatalf("unexpected partial ACK state: %+v", cc.unacked)
	}
	cc.processACKLocked(parsedTCPSeg{seq: cc.rcvNxt, ack: startSeq + 1000, flags: tcpFlagACK, win: 1000}, time.Now())
	if len(cc.unacked) != 0 {
		cc.mu.Unlock()
		t.Fatalf("expected unacked cleared after full ACK, got %d", len(cc.unacked))
	}

	// Old duplicate segment with FIN must not set finReceived.
	cc.finReceived = false
	cc.processDataAndFINLocked(parsedTCPSeg{seq: cc.rcvNxt - 5, flags: tcpFlagFIN, data: []byte("ab")}, time.Now())
	if cc.finReceived {
		cc.mu.Unlock()
		t.Fatal("stale FIN segment must not set finReceived")
	}
	cc.mu.Unlock()

	// Concurrent Read unblocked by Close() returns net.ErrClosed (not io.EOF).
	readErrCh := make(chan error, 1)
	go func() {
		_, rerr := cc.Read(buf[:])
		readErrCh <- rerr
	}()
	time.Sleep(20 * time.Millisecond)
	_ = cc.Close()
	select {
	case rerr := <-readErrCh:
		if !errors.Is(rerr, net.ErrClosed) {
			t.Fatalf("Read after local Close() = %v, want net.ErrClosed", rerr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read blocked after Close()")
	}
}
