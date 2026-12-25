package client

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/quic-go"
)

type trackingDatagramConn struct {
	quic.Connection
	released atomic.Int64
	lastSent []byte
	mu       sync.Mutex
}

func (c *trackingDatagramConn) ReleaseDatagram(b []byte) {
	c.released.Add(1)
}

func (c *trackingDatagramConn) SendDatagram(b []byte) error {
	c.mu.Lock()
	c.lastSent = append(c.lastSent[:0], b...)
	c.mu.Unlock()
	return nil
}

func TestUDPConnRejectsInvalidAddrPortAndUnmapsIPv4(t *testing.T) {
	conn := &trackingDatagramConn{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sm := &udpSessionManager{conn: conn, ctx: ctx, cancel: cancel}
	u := &udpConn{
		ID:        7,
		ReceiveCh: make(chan []byte, 4),
		conn:      conn,
		sm:        sm,
		ctx:       ctx,
		cancel:    cancel,
	}
	sm.connMap.Store(u.ID, u)
	defer u.Close()

	var dropped *netproxy.ErrDatagramDropped
	if _, err := u.WriteToAddrPort([]byte("hi"), netip.AddrPort{}); !errors.As(err, &dropped) {
		t.Fatalf("WriteToAddrPort(invalid) err = %v, want *netproxy.ErrDatagramDropped", err)
	}

	mapped := netip.MustParseAddrPort("[::ffff:1.2.3.4]:53")
	if _, err := u.WriteToAddrPort([]byte("ok"), mapped); err != nil {
		t.Fatalf("WriteToAddrPort(mapped): %v", err)
	}
	// Serialized address string must be "1.2.3.4:53", not "[::ffff:1.2.3.4]:53".
	if !bytesContains(conn.lastSent, []byte("1.2.3.4:53")) || bytesContains(conn.lastSent, []byte("::ffff:")) {
		t.Fatalf("expected unmapped IPv4 addr in serialized packet, got %q", conn.lastSent)
	}
}

func bytesContains(haystack, needle []byte) bool {
	if len(needle) == 0 {
		return true
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		match := true
		for j := range needle {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func TestUDPConnCloseFeedRaceReleasesAllDatagrams(t *testing.T) {
	const iters = 200
	const perIter = 16

	conn := &trackingDatagramConn{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sm := &udpSessionManager{conn: conn, ctx: ctx, cancel: cancel}

	var fed int64
	for i := 1; i <= iters; i++ {
		uCtx, uCancel := context.WithCancel(ctx)
		u := &udpConn{
			ID:        uint32(i),
			ReceiveCh: make(chan []byte, 8),
			conn:      conn,
			sm:        sm,
			ctx:       uCtx,
			cancel:    uCancel,
		}
		sm.connMap.Store(u.ID, u)

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range perIter {
				pkt := make([]byte, 16)
				binary.BigEndian.PutUint32(pkt[:4], u.ID)
				sm.feed(pkt)
			}
		}()
		go func() {
			defer wg.Done()
			_ = u.Close()
		}()
		wg.Wait()
		fed += perIter
	}

	if got := conn.released.Load(); got != fed {
		t.Fatalf("leaked datagrams on Close/feed race: released %d of %d", got, fed)
	}
}
