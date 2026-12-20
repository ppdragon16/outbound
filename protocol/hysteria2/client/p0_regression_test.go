package client

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/protocol/hysteria2/internal/protocol"
	"github.com/daeuniverse/outbound/protocol/hysteria2/internal/utils"
	"github.com/daeuniverse/quic-go"
)

type fakeQStream struct {
	quic.Stream
	r *bytes.Buffer
	w *bytes.Buffer
}

func (f *fakeQStream) Read(p []byte) (int, error)       { return f.r.Read(p) }
func (f *fakeQStream) Write(p []byte) (int, error)      { return f.w.Write(p) }
func (f *fakeQStream) SetDeadline(time.Time) error      { return nil }
func (f *fakeQStream) SetReadDeadline(time.Time) error  { return nil }
func (f *fakeQStream) SetWriteDeadline(time.Time) error { return nil }

type fakeQuicConn struct {
	quic.Connection
	sendErr error
}

func (f *fakeQuicConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}
func (f *fakeQuicConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
}
func (f *fakeQuicConn) SendDatagram([]byte) error { return f.sendErr }
func (f *fakeQuicConn) ReleaseDatagram([]byte)    {}

// TestTCPConnFastOpenRejectionReturnsError verifies that when the server
// rejects a FastOpen TCP request (!ok, err == nil), tcpConn.Read returns a
// non-nil error instead of swallowing it via oops.Wrapf(nil, ...).
func TestTCPConnFastOpenRejectionReturnsError(t *testing.T) {
	var resp bytes.Buffer
	if err := protocol.WriteTCPResponse(&resp, false, "access denied"); err != nil {
		t.Fatal(err)
	}
	tc := &tcpConn{
		Orig:        &utils.QStream{Stream: &fakeQStream{r: &resp, w: bytes.NewBuffer(nil)}},
		Established: false,
	}
	_, err := tc.Read(make([]byte, 16))
	if err == nil || !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("tcpConn.Read err = %v, want error containing 'access denied'", err)
	}
}

// TestDialConnRejectionAndNilConn verifies non-FastOpen rejection returns a
// non-nil error (never (nil, nil)) and a nil c.conn returns net.ErrClosed
// rather than panicking on conn.LocalAddr().
func TestDialConnRejectionAndNilConn(t *testing.T) {
	c, err := NewClient(&Config{
		Addrs:      []net.Addr{&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}},
		NextDialer: direct.Direct,
		FastOpen:   false,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Nil c.conn (e.g. after Disconnect) must return net.ErrClosed.
	stNil := &utils.QStream{Stream: &fakeQStream{r: bytes.NewBuffer(nil), w: bytes.NewBuffer(nil)}}
	if conn, err := c.DialConn(stNil, "example.com:80", time.Time{}); !errors.Is(err, net.ErrClosed) || conn != nil {
		t.Fatalf("DialConn with nil conn = (%v, %v), want (nil, net.ErrClosed)", conn, err)
	}

	// Server rejection (!ok, err == nil) must return a non-nil error.
	c.conn = &fakeQuicConn{}
	var resp bytes.Buffer
	if err := protocol.WriteTCPResponse(&resp, false, "blocked target"); err != nil {
		t.Fatal(err)
	}
	stRej := &utils.QStream{Stream: &fakeQStream{r: &resp, w: bytes.NewBuffer(nil)}}
	conn, err := c.DialConn(stRej, "example.com:80", time.Time{})
	if conn != nil || err == nil || !strings.Contains(err.Error(), "blocked target") {
		t.Fatalf("DialConn rejection = (%v, %v), want (nil, error containing 'blocked target')", conn, err)
	}
}

// TestUDPSessionManagerNewUDPConcurrentUniqueIDs verifies concurrent NewUDP
// calls do not race on nextID and assign unique session IDs.
func TestUDPSessionManagerNewUDPConcurrentUniqueIDs(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sm := &udpSessionManager{
		conn:   &fakeQuicConn{},
		ctx:    ctx,
		cancel: cancel,
	}

	const n = 32
	ids := make(chan uint32, n)
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pc, err := sm.NewUDP()
			if err != nil {
				t.Errorf("NewUDP: %v", err)
				return
			}
			u := pc.(*udpConn)
			ids <- u.ID
			_ = u.Close()
		}()
	}
	wg.Wait()
	close(ids)

	seen := make(map[uint32]bool, n)
	for id := range ids {
		if id == 0 {
			t.Fatal("session ID must be non-zero")
		}
		if seen[id] {
			t.Fatalf("duplicate session ID %d", id)
		}
		seen[id] = true
	}
	if len(seen) != n {
		t.Fatalf("got %d unique IDs, want %d", len(seen), n)
	}
}

// TestUDPConnWriteErrorAndCloseScratchRace verifies SendDatagram failure
// returns (0, err) and concurrent WriteToAddrPort + Close never leaves an
// orphaned writeScratch behind.
func TestUDPConnWriteErrorAndCloseScratchRace(t *testing.T) {
	sendErr := errors.New("send failed")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sm := &udpSessionManager{
		conn:   &fakeQuicConn{sendErr: sendErr},
		ctx:    ctx,
		cancel: cancel,
	}
	pc, err := sm.NewUDP()
	if err != nil {
		t.Fatal(err)
	}
	u := pc.(*udpConn)

	n, err := u.WriteToAddrPort([]byte("hello"), netip.MustParseAddrPort("1.1.1.1:53"))
	if n != 0 || !errors.Is(err, sendErr) {
		t.Fatalf("WriteToAddrPort on error = (%d, %v), want (0, %v)", n, err, sendErr)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 50 {
			_, _ = u.WriteToAddrPort([]byte("race"), netip.MustParseAddrPort("1.1.1.1:53"))
		}
	}()
	go func() {
		defer wg.Done()
		_ = u.Close()
	}()
	wg.Wait()

	u.writeMu.Lock()
	leaked := u.writeScratch != nil
	u.writeMu.Unlock()
	if leaked {
		t.Fatal("writeScratch remained allocated after Close()")
	}
}
