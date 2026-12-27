package anytls

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/pool"
)

type nopConn struct{}

func (nopConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (nopConn) Write(p []byte) (int, error)      { return len(p), nil }
func (nopConn) Close() error                     { return nil }
func (nopConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (nopConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (nopConn) SetDeadline(time.Time) error      { return nil }
func (nopConn) SetReadDeadline(time.Time) error  { return nil }
func (nopConn) SetWriteDeadline(time.Time) error { return nil }

// TestDisconnectAndCleanupNoDeadlockWithRemoveStream hammers the exact
// 3-goroutine interleaving (removeStream vs cleanupIdleSessions/Disconnect vs
// manageSession) that previously caused an AB-BA deadlock across d.mu,
// s.streamLock, and unbuffered s.closeStreamChan.
func TestDisconnectAndCleanupNoDeadlockWithRemoveStream(t *testing.T) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 20 {
			ctx, cancel := context.WithCancel(context.Background())
			d := &Dialer{
				sessions:                 make(map[uint64]*session),
				idleSessions:             make(map[uint64]*session),
				idleSessionCheckInterval: time.Hour,
				idleSessionTimeout:       time.Millisecond,
				minIdleSession:           4,
				ctx:                      ctx,
				cancel:                   cancel,
			}

			var wg sync.WaitGroup
			for seq := uint64(1); seq <= 8; seq++ {
				s := newSession(nopConn{}, seq)
				s.idleSince = time.Now().Add(-time.Minute)
				s.onIdle = d.returnSessionToPool
				s.onClose = d.onSessionClose
				s.streams = make(map[uint32]*stream)
				d.mu.Lock()
				d.sessions[seq] = s
				d.idleSessions[seq] = s
				d.mu.Unlock()

				// Register multiple streams and concurrently remove them.
				for sid := uint32(1); sid <= 4; sid++ {
					st := newStream(s, sid)
					s.streamLock.Lock()
					s.streams[sid] = st
					s.activeStreams.Add(1)
					s.streamLock.Unlock()
					wg.Add(1)
					go func(s *session, sid uint32) {
						defer wg.Done()
						s.removeStream(sid)
					}(s, sid)
				}
			}

			wg.Add(2)
			go func() {
				defer wg.Done()
				for range 20 {
					d.cleanupIdleSessions()
				}
			}()
			go func() {
				defer wg.Done()
				d.cancel()
				d.mu.Lock()
				toClose := make([]*session, 0, len(d.sessions))
				for seq, s := range d.sessions {
					toClose = append(toClose, s)
					delete(d.sessions, seq)
				}
				clear(d.idleSessions)
				d.mu.Unlock()
				for _, s := range toClose {
					s.Close()
				}
			}()
			wg.Wait()
		}
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("deadlock detected between removeStream, cleanupIdleSessions, manageSession, and Disconnect")
	}
}

// TestPacketStreamShortBufferPreservesRingAndNoUAF verifies that when the
// 2-byte length prefix ends at a chunk boundary (or spans two 1-byte chunks),
// an ErrShortBuffer does not pop/free chunks or corrupt subsequent reads.
func TestPacketStreamShortBufferPreservesRingAndNoUAF(t *testing.T) {
	t.Run("exact_2B_prefix_chunk", func(t *testing.T) {
		s := newSession(nopConn{}, 1)
		defer s.Close()
		ps := &packetStream{
			stream: newStream(s, 1),
			addr:   netip.MustParseAddrPort("1.1.1.1:53"),
		}
		defer ps.stream.closeRead()

		want := []byte("0123456789")
		hdr := pool.GetBuffer(2)
		binary.BigEndian.PutUint16(hdr, uint16(len(want)))
		body := pool.GetBuffer(len(want))
		copy(body, want)

		ps.pushData(hdr)
		ps.pushData(body)

		// Too-small buffer must return ErrShortBuffer without corrupting the ring.
		if _, _, err := ps.ReadFromAddrPort(make([]byte, 4)); !errors.Is(err, io.ErrShortBuffer) {
			t.Fatalf("short ReadFromAddrPort err = %v, want io.ErrShortBuffer", err)
		}

		// Retry with an adequate buffer must deliver the full datagram intact.
		got := make([]byte, 32)
		n, addr, err := ps.ReadFromAddrPort(got)
		if err != nil {
			t.Fatalf("retry ReadFromAddrPort err = %v", err)
		}
		if addr != ps.addr || !bytes.Equal(got[:n], want) {
			t.Fatalf("got (%v, %q), want (%v, %q)", addr, got[:n], ps.addr, want)
		}
	})

	t.Run("split_1B_prefix_chunks", func(t *testing.T) {
		s := newSession(nopConn{}, 2)
		defer s.Close()
		ps := &packetStream{
			stream: newStream(s, 1),
			addr:   netip.MustParseAddrPort("8.8.8.8:53"),
		}
		defer ps.stream.closeRead()

		want := []byte("hello")
		b0 := pool.GetBuffer(1)
		b0[0] = 0
		b1 := pool.GetBuffer(1)
		b1[0] = byte(len(want))
		body := pool.GetBuffer(len(want))
		copy(body, want)

		ps.pushData(b0)
		ps.pushData(b1)
		ps.pushData(body)

		if _, _, err := ps.ReadFromAddrPort(make([]byte, 2)); !errors.Is(err, io.ErrShortBuffer) {
			t.Fatalf("short ReadFromAddrPort err = %v, want io.ErrShortBuffer", err)
		}
		got := make([]byte, 16)
		n, _, err := ps.ReadFromAddrPort(got)
		if err != nil || !bytes.Equal(got[:n], want) {
			t.Fatalf("retry = (%q, %v), want (%q, nil)", got[:n], err, want)
		}
	})
}

// TestPacketStreamReadDeadlineUnblocksBothWaitLoops verifies SetReadDeadline
// interrupts both the length-prefix wait loop and the payload wait loop, and
// leaves framing aligned if the remaining payload arrives after the timeout.
func TestPacketStreamReadDeadlineUnblocksBothWaitLoops(t *testing.T) {
	s := newSession(nopConn{}, 1)
	defer s.Close()
	ps := &packetStream{
		stream: newStream(s, 1),
		addr:   netip.MustParseAddrPort("1.1.1.1:53"),
	}
	defer ps.stream.closeRead()

	// 1) Timeout waiting for 2-byte length prefix.
	_ = ps.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
	buf := make([]byte, 64)
	if _, _, err := ps.ReadFromAddrPort(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("prefix wait err = %v, want os.ErrDeadlineExceeded", err)
	}

	// 2) Timeout waiting for rest of payload must preserve the 2-byte prefix.
	part1 := pool.GetBuffer(6)
	binary.BigEndian.PutUint16(part1[:2], 10)
	copy(part1[2:], "abcd")
	ps.pushData(part1)

	_ = ps.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
	if _, _, err := ps.ReadFromAddrPort(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("payload wait err = %v, want os.ErrDeadlineExceeded", err)
	}

	// Clear deadline, push remaining 6 bytes, and read the intact 10-byte datagram.
	_ = ps.SetReadDeadline(time.Time{})
	part2 := pool.GetBuffer(6)
	copy(part2, "efghij")
	ps.pushData(part2)

	n, _, err := ps.ReadFromAddrPort(buf)
	if err != nil || string(buf[:n]) != "abcdefghij" {
		t.Fatalf("after timeout recovery = (%q, %v), want (%q, nil)", buf[:n], err, "abcdefghij")
	}
}

// TestPacketStreamFragmentedAcrossManyChunksNoDeadlock verifies a single UDP
// datagram split across >16 PSH chunks does not deadlock pushData against
// ReadFromAddrPort.
func TestPacketStreamFragmentedAcrossManyChunksNoDeadlock(t *testing.T) {
	s := newSession(nopConn{}, 1)
	defer s.Close()
	ps := &packetStream{
		stream: newStream(s, 1),
		addr:   netip.MustParseAddrPort("1.1.1.1:53"),
	}
	defer ps.stream.closeRead()

	const numChunks = 40 // > initial chunkRingSize (16)
	const chunkLen = 10
	want := bytes.Repeat([]byte("0123456789"), numChunks)

	hdr := pool.GetBuffer(2)
	binary.BigEndian.PutUint16(hdr, uint16(len(want)))
	ps.pushData(hdr)
	for i := range numChunks {
		c := pool.GetBuffer(chunkLen)
		copy(c, want[i*chunkLen:(i+1)*chunkLen])
		ps.pushData(c)
	}

	got := make([]byte, len(want))
	n, _, err := ps.ReadFromAddrPort(got)
	if err != nil || !bytes.Equal(got[:n], want) {
		t.Fatalf("ReadFromAddrPort = (%d bytes, %v), want %d bytes", n, err, len(want))
	}
}

// TestParseErrorsDoNotLeakSessionsOrStreams verifies invalid addresses fail
// before checking out pooled sessions or opening streams.
func TestParseErrorsDoNotLeakSessionsOrStreams(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newSession(nopConn{}, 1)
	defer s.Close()

	// newPacketStream with invalid packetAddr must not open a stream.
	if _, err := s.newPacketStream("sp.v2.udp-over-tcp.arpa:53", "not-an-ip-port"); err == nil {
		t.Fatal("newPacketStream with invalid packetAddr succeeded, want error")
	}
	if got := s.ActiveStreams(); got != 0 {
		t.Fatalf("ActiveStreams() = %d after invalid newPacketStream, want 0", got)
	}

	// Dialer.DialContext / ListenPacket with bad addr must leave idleSessions untouched.
	d := &Dialer{
		sessions:       map[uint64]*session{1: s},
		idleSessions:   map[uint64]*session{1: s},
		minIdleSession: 1,
		ctx:            ctx,
		cancel:         cancel,
	}
	if _, err := d.DialContext(ctx, "tcp", "missing-port"); err == nil {
		t.Fatal("DialContext with invalid addr succeeded, want error")
	}
	if _, err := d.ListenPacket(ctx, "missing-port"); err == nil {
		t.Fatal("ListenPacket with invalid addr succeeded, want error")
	}
	d.mu.Lock()
	idle := len(d.idleSessions)
	d.mu.Unlock()
	if idle != 1 {
		t.Fatalf("idleSessions = %d after invalid address errors, want 1 (session leaked)", idle)
	}
}

// TestStreamExpiredReadDeadlineDoesNotClearDeadline verifies that calling
// SetReadDeadline with an already-expired timestamp keeps the expired deadline
// armed so both pending and subsequent Read calls return os.ErrDeadlineExceeded
// immediately instead of blocking forever.
func TestStreamExpiredReadDeadlineDoesNotClearDeadline(t *testing.T) {
	s := newSession(nopConn{}, 1)
	defer s.Close()
	st := newStream(s, 1)
	defer st.closeRead()

	// Case 1: Set an expired deadline BEFORE Read.
	if err := st.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("SetReadDeadline(past): %v", err)
	}
	buf := make([]byte, 16)
	if _, err := st.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Read after past deadline = %v, want os.ErrDeadlineExceeded", err)
	}

	// Clear deadline, park a Read goroutine, then interrupt it with an expired deadline.
	if err := st.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("SetReadDeadline(zero): %v", err)
	}
	errCh := make(chan error, 1)
	go func() {
		_, err := st.Read(make([]byte, 16))
		errCh <- err
	}()
	time.Sleep(15 * time.Millisecond)
	if err := st.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("SetReadDeadline(past while parked): %v", err)
	}
	select {
	case err := <-errCh:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("parked Read interrupted by past deadline = %v, want os.ErrDeadlineExceeded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("parked Read blocked forever after SetReadDeadline(past)")
	}
}
