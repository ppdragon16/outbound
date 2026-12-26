package mux

import (
	"context"
	"io"
	"math"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

func TestDeadlineNanoUnixEpochAndPreEpoch(t *testing.T) {
	if got := common.DeadlineUnixNano(time.Time{}); got != 0 {
		t.Fatalf("DeadlineUnixNano(zero) = %d, want 0", got)
	}
	if got := common.DeadlineUnixNano(time.Unix(0, 0)); got == 0 {
		t.Fatal("DeadlineUnixNano(Unix(0,0)) = 0, want non-zero expired sentinel")
	}
	if got := common.DeadlineUnixNano(time.Unix(-10, 0)); got == 0 {
		t.Fatal("DeadlineUnixNano(pre-epoch) = 0, want non-zero expired sentinel")
	}
}

func TestOpenStreamSkipsOccupiedIDOnWraparound(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Drain writes so openStream's SessionStatusNew write completes.
	go func() { _, _ = io.Copy(io.Discard, c2) }()

	s := newSession(c1, 0)
	defer s.Close()

	existing := newStream(s, 1)
	s.streamsMu.Lock()
	s.streams[1] = existing
	s.streamsMu.Unlock()
	// Next uint16(nextID.Add(1)) wraps to 0 -> then 1 (occupied!) -> must advance to 2.
	s.nextID.Store(0xffff)

	st, err := s.openStream("tcp", "1.1.1.1", 443)
	if err != nil {
		t.Fatalf("openStream: %v", err)
	}
	if st.id != 2 {
		t.Fatalf("allocated id = %d, want 2 (skipping occupied id 1)", st.id)
	}
	s.streamsMu.RLock()
	got1 := s.streams[1]
	s.streamsMu.RUnlock()
	if got1 != existing {
		t.Fatal("occupied stream 1 was overwritten on uint16 wraparound")
	}
}

func TestDeadlineNanoOutOfRangeClamping(t *testing.T) {
	farFuture := time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := common.DeadlineUnixNano(farFuture); got != math.MaxInt64 {
		t.Fatalf("DeadlineUnixNano(9999) = %d, want math.MaxInt64", got)
	}
	pre1678 := time.Date(1600, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := common.DeadlineUnixNano(pre1678); got != 1 {
		t.Fatalf("DeadlineUnixNano(1600) = %d, want 1", got)
	}
}

type stubMuxDialer struct {
	netproxy.Dialer
	dials int
}

func (d *stubMuxDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.dials++
	c1, c2 := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, c2) }()
	return c1, nil
}

func (d *stubMuxDialer) Disconnect() error { return nil }

func TestMuxGetSessionSkipsExhaustedSessionWhenConcurrencyUnbounded(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() { _, _ = io.Copy(io.Discard, c2) }()

	full := newSession(c1, 0)
	defer func() {
		full.streamsMu.Lock()
		clear(full.streams)
		full.streamsMu.Unlock()
		_ = full.Close()
	}()
	dummy := newStream(full, 0)
	full.streamsMu.Lock()
	for id := uint16(1); id != 0; id++ {
		full.streams[id] = dummy
	}
	full.streamsMu.Unlock()

	dialer := &stubMuxDialer{}
	m := &Mux{
		StatelessDialer: protocol.StatelessDialer{ParentDialer: dialer},
		Addr:            "127.0.0.1:443",
		Concurrency:     0, // unbounded -> must still cap at 65535
		sessions:        []*session{full},
	}
	defer func() {
		full.streamsMu.Lock()
		clear(full.streams)
		full.streamsMu.Unlock()
		_ = m.Disconnect()
	}()

	sess, err := m.getSession(context.Background())
	if err != nil {
		t.Fatalf("getSession: %v", err)
	}
	if sess == full {
		t.Fatal("getSession returned a 65535-stream-exhausted session")
	}
	if dialer.dials != 1 {
		t.Fatalf("dials = %d, want 1", dialer.dials)
	}
}
