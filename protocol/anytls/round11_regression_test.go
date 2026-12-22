package anytls

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"
)

type recordingDeadlineConn struct {
	nopConn
	mu             sync.Mutex
	writeDeadlines []time.Time
	lastWriteDL    time.Time
}

func (c *recordingDeadlineConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadlines = append(c.writeDeadlines, t)
	c.lastWriteDL = t
	c.mu.Unlock()
	return nil
}

func TestSessionProbeRestoresZeroWriteDeadline(t *testing.T) {
	raw := &recordingDeadlineConn{}
	s := newSession(raw, 1)
	s.sendPadding = false

	if err := s.Probe(); err != nil {
		t.Fatalf("Probe: %v", err)
	}
	raw.mu.Lock()
	last := raw.lastWriteDL
	raw.mu.Unlock()
	if !last.IsZero() {
		t.Fatalf("Probe left lingering write deadline %v, want zero", last)
	}

	// Now arm a caller write deadline and verify Probe restores it (not zero).
	wantDL := time.Now().Add(30 * time.Second).Truncate(time.Millisecond)
	if err := s.setUserWriteDeadline(wantDL); err != nil {
		t.Fatalf("setUserWriteDeadline: %v", err)
	}
	if err := s.Probe(); err != nil {
		t.Fatalf("Probe with user deadline: %v", err)
	}
	raw.mu.Lock()
	last = raw.lastWriteDL
	raw.mu.Unlock()
	if !last.Equal(wantDL) {
		t.Fatalf("Probe restored write deadline %v, want %v", last, wantDL)
	}
}

func TestPacketStreamWriteDeadlineIsolatedFromSessionConn(t *testing.T) {
	raw := &recordingDeadlineConn{}
	s := newSession(raw, 1)
	s.sendPadding = false
	ps := &packetStream{
		stream: newStream(s, 1),
		addr:   netip.MustParseAddrPort("1.1.1.1:53"),
	}
	defer ps.stream.closeRead()

	past := time.Now().Add(-time.Second)
	if err := ps.SetWriteDeadline(past); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	if _, err := ps.WriteToAddrPort([]byte("hi"), ps.addr); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("WriteToAddrPort err = %v, want os.ErrDeadlineExceeded", err)
	}
	raw.mu.Lock()
	calls := len(raw.writeDeadlines)
	raw.mu.Unlock()
	if calls != 0 {
		t.Fatalf("expired per-stream write deadline touched underlying conn %d times, want 0", calls)
	}
}

func TestSessionConnTransportEOFMarksDeadNotPooled(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()

	s := newSession(c1, 1)
	s.sendPadding = false
	sc := &sessionConn{session: s, id: 1}

	// Peer closes underlying transport cleanly without sending cmdFIN.
	_ = c2.Close()

	buf := make([]byte, 16)
	_, err := sc.Read(buf)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("Read err = %v, want io.EOF", err)
	}
	if !sc.readHadError.Load() {
		t.Fatal("transport io.EOF must set readHadError so Close destroys the dead session")
	}
	_ = sc.Close()
	if !s.Closed() {
		t.Fatal("sessionConn.Close must tear down session after transport EOF instead of returning to pool")
	}
}

type blockingDeadlineConn struct {
	recordingDeadlineConn
	entered chan struct{}
	release chan struct{}
}

func (c *blockingDeadlineConn) Write(p []byte) (int, error) {
	select {
	case <-c.entered:
	default:
		close(c.entered)
	}
	<-c.release
	return len(p), nil
}

func TestSessionClearDeadlinesDoesNotDisarmActiveProbeDeadline(t *testing.T) {
	raw := &blockingDeadlineConn{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	s := newSession(raw, 1)
	s.sendPadding = false

	probeDone := make(chan error, 1)
	go func() {
		probeDone <- s.Probe()
	}()
	<-raw.entered

	// Concurrent clearDeadlines must NOT overwrite the active Probe deadline with zero.
	s.clearDeadlines()
	raw.mu.Lock()
	during := raw.lastWriteDL
	raw.mu.Unlock()
	if during.IsZero() {
		close(raw.release)
		<-probeDone
		t.Fatal("clearDeadlines wiped active Probe write deadline to zero while Probe was in flight")
	}

	close(raw.release)
	if err := <-probeDone; err != nil {
		t.Fatalf("Probe: %v", err)
	}
	raw.mu.Lock()
	after := raw.lastWriteDL
	raw.mu.Unlock()
	if !after.IsZero() {
		t.Fatalf("Probe left deadline %v after completion, want zero", after)
	}
}

func TestStreamSetWriteDeadlineInterruptsBlockedWriteAndUnixEpoch(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	s := newSession(c1, 1)
	s.sendPadding = false
	st := newStream(s, 7)
	defer st.closeRead()

	// time.Unix(0, 0) must not collide with the 0 = unset sentinel.
	if err := st.SetWriteDeadline(time.Unix(0, 0)); err != nil {
		t.Fatalf("SetWriteDeadline(Unix(0,0)): %v", err)
	}
	if _, err := st.Write([]byte("epoch")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Write with time.Unix(0,0) err = %v, want os.ErrDeadlineExceeded", err)
	}

	// Clear deadline, start a blocked Write, then interrupt it via SetWriteDeadline(now).
	if err := st.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatalf("SetWriteDeadline(zero): %v", err)
	}
	writeDone := make(chan error, 1)
	go func() {
		_, err := st.Write([]byte("blocked"))
		writeDone <- err
	}()
	time.Sleep(30 * time.Millisecond)
	if err := st.SetWriteDeadline(time.Now()); err != nil {
		t.Fatalf("SetWriteDeadline(now): %v", err)
	}
	select {
	case err := <-writeDone:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("interrupted stream.Write err = %v, want os.ErrDeadlineExceeded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("stream.SetWriteDeadline(now) did not interrupt blocked stream.Write")
	}
}

type failOnNthWriteConn struct {
	nopConn
	failAt int
	calls  int
}

func (c *failOnNthWriteConn) Write(p []byte) (int, error) {
	c.calls++
	if c.calls == c.failAt {
		return 0, os.ErrDeadlineExceeded
	}
	return len(p), nil
}

func TestPacketStreamPartialMultiFrameWriteClosesStream(t *testing.T) {
	raw := &failOnNthWriteConn{failAt: 2}
	s := newSession(raw, 1)
	s.sendPadding = false
	ps := &packetStream{
		stream: newStream(s, 1),
		addr:   netip.MustParseAddrPort("1.1.1.1:53"),
	}

	// Payload > 32 KiB splits across 2 PSH frames; fail the 2nd frame.
	big := make([]byte, maxFramePayloadSize+128)
	if _, err := ps.WriteToAddrPort(big, ps.addr); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("partial multi-frame WriteToAddrPort err = %v, want os.ErrDeadlineExceeded", err)
	}
	if !ps.closed.Load() {
		t.Fatal("packetStream must be closed after partial multi-frame write to prevent UDP framing corruption")
	}
	if _, err := ps.WriteToAddrPort([]byte("next"), ps.addr); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("subsequent WriteToAddrPort err = %v, want net.ErrClosed", err)
	}
}
