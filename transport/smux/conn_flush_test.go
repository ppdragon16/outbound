package smux

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/protocol/socks5"
	smuxcore "github.com/daeuniverse/outbound/transport/smux/smux"
)

type recordWriteConn struct {
	net.Conn
	mu          sync.Mutex
	writes      [][]byte
	closed      atomic.Bool
	writeClosed atomic.Bool
}

func (c *recordWriteConn) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	c.mu.Lock()
	c.writes = append(c.writes, cp)
	c.mu.Unlock()
	return len(p), nil
}

func (c *recordWriteConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *recordWriteConn) Close() error                     { c.closed.Store(true); return nil }
func (c *recordWriteConn) CloseWrite() error                { c.writeClosed.Store(true); return nil }
func (c *recordWriteConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *recordWriteConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *recordWriteConn) SetDeadline(time.Time) error      { return nil }
func (c *recordWriteConn) SetReadDeadline(time.Time) error  { return nil }
func (c *recordWriteConn) SetWriteDeadline(time.Time) error { return nil }

func (c *recordWriteConn) snapshot() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([][]byte, len(c.writes))
	copy(out, c.writes)
	return out
}

type blockingWriteConn struct {
	net.Conn
	writeStarted chan struct{}
	writeDone    chan struct{}
	startOnce    sync.Once
	doneOnce     sync.Once
	unblock      chan struct{}
	closeOnce    sync.Once
}

func (c *blockingWriteConn) Write([]byte) (int, error) {
	c.startOnce.Do(func() { close(c.writeStarted) })
	defer c.doneOnce.Do(func() { close(c.writeDone) })
	<-c.unblock
	return 0, net.ErrClosed
}

func (c *blockingWriteConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *blockingWriteConn) Close() error {
	c.closeOnce.Do(func() { close(c.unblock) })
	return nil
}
func (c *blockingWriteConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *blockingWriteConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *blockingWriteConn) SetDeadline(time.Time) error      { return nil }
func (c *blockingWriteConn) SetReadDeadline(time.Time) error  { return nil }
func (c *blockingWriteConn) SetWriteDeadline(time.Time) error { return nil }

func encodeTestTCPStreamRequest(t *testing.T, addr string) []byte {
	t.Helper()
	info, err := socks5.AddressFromString(addr)
	if err != nil {
		t.Fatalf("AddressFromString(%q): %v", addr, err)
	}
	var hdr [2 + 1 + 1 + 255 + 2]byte
	addrLen, err := socks5.WriteAddrInfoInplace(info, hdr[2:])
	if err != nil {
		t.Fatalf("WriteAddrInfoInplace: %v", err)
	}
	return append([]byte(nil), hdr[:2+addrLen]...)
}

var errBannerDone = errors.New("banner complete")

type stopAfterNWriter struct {
	buf  bytes.Buffer
	want int
}

func (w *stopAfterNWriter) Write(p []byte) (int, error) {
	rem := w.want - w.buf.Len()
	if rem <= 0 {
		return 0, errBannerDone
	}
	if len(p) > rem {
		p = p[:rem]
	}
	n, _ := w.buf.Write(p)
	if w.buf.Len() == w.want {
		return n, errBannerDone
	}
	return n, nil
}

func TestSmuxTCPInitialFlushServerSpeaksFirst(t *testing.T) {
	old := smuxInitialFlushDelay.Swap(int64(20 * time.Millisecond))
	defer smuxInitialFlushDelay.Store(old)

	banner := []byte("SSH-2.0-test\r\n")
	payload := []byte("client-hello")
	cases := []struct {
		name          string
		proto         string
		deferH2Header bool
		useWriteTo    bool
	}{
		{name: "smux", proto: "smux"},
		{name: "yamux", proto: "yamux"},
		{name: "h2mux", proto: "h2mux"},
		{name: "h2mux_deferred_200", proto: "h2mux", deferH2Header: true},
		{name: "smux_writeto", proto: "smux", useWriteTo: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := startTestSingMuxServer(t, testSingMuxServerOpts{
				tcpBanner:     banner,
				deferH2Header: tc.deferH2Header,
			}, nil, nil)
			d := &Smux{Dialer: &countingDialer{addr: addr}, Protocol: tc.proto}
			defer d.Disconnect()

			conn, err := d.DialContext(context.Background(), "tcp", "1.2.3.4:22")
			if err != nil {
				t.Fatalf("DialContext(%s): %v", tc.proto, err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(time.Second))

			if tc.useWriteTo {
				w := stopAfterNWriter{want: len(banner)}
				n, err := conn.(io.WriterTo).WriteTo(&w)
				if !errors.Is(err, errBannerDone) || n != int64(len(banner)) {
					t.Fatalf("WriteTo banner = (%d, %v), want (%d, %v)", n, err, len(banner), errBannerDone)
				}
				if !bytes.Equal(w.buf.Bytes(), banner) {
					t.Fatalf("banner = %q, want %q", w.buf.Bytes(), banner)
				}
			} else {
				gotBanner := make([]byte, len(banner))
				if _, err := io.ReadFull(conn, gotBanner); err != nil {
					t.Fatalf("ReadFull banner without prior Write: %v", err)
				}
				if !bytes.Equal(gotBanner, banner) {
					t.Fatalf("banner = %q, want %q", gotBanner, banner)
				}
			}

			if _, err := conn.Write(payload); err != nil {
				t.Fatalf("Write after initial flush: %v", err)
			}
			gotEcho := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, gotEcho); err != nil {
				t.Fatalf("ReadFull echo: %v", err)
			}
			if !bytes.Equal(gotEcho, payload) {
				t.Fatalf("echo = %q, want %q", gotEcho, payload)
			}
		})
	}
}

func TestSmuxTCPInitialFlushIdleStreamError(t *testing.T) {
	old := smuxInitialFlushDelay.Swap(int64(20 * time.Millisecond))
	defer smuxInitialFlushDelay.Store(old)

	for _, proto := range []string{"smux", "yamux", "h2mux"} {
		t.Run(proto, func(t *testing.T) {
			addr := startTestSingMuxServer(t, testSingMuxServerOpts{streamErrMsg: "connection refused"}, nil, nil)
			d := &Smux{Dialer: &countingDialer{addr: addr}, Protocol: proto}
			defer d.Disconnect()

			conn, err := d.DialContext(context.Background(), "tcp", "1.2.3.4:80")
			if err != nil {
				t.Fatalf("DialContext(%s): %v", proto, err)
			}
			defer conn.Close()
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))

			var buf [16]byte
			_, err = conn.Read(buf[:])
			if err == nil || !strings.Contains(err.Error(), "connection refused") {
				t.Fatalf("Read err = %v, want error containing %q", err, "connection refused")
			}
		})
	}
}

func TestSmuxTCPClientWriteCancelsFlushAndCoalesces(t *testing.T) {
	t.Run("CoalesceAndCancel", func(t *testing.T) {
		raw := &recordWriteConn{}
		c := newTCPConnWithDelay(raw, "1.1.1.1:80", 200*time.Millisecond)
		defer c.Close()

		payload := []byte("GET /")
		n, err := c.Write(payload)
		if err != nil || n != len(payload) {
			t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(payload))
		}
		if c.hasFlushTimer.Load() {
			t.Fatal("hasFlushTimer must be false after first Write")
		}
		// Calling flushHeader directly after Write must be a strict no-op.
		c.flushHeader()

		writes := raw.snapshot()
		if len(writes) != 1 {
			t.Fatalf("underlying write count = %d, want 1", len(writes))
		}
		if len(writes[0]) <= len(payload) || !bytes.HasSuffix(writes[0], payload) {
			t.Fatalf("first write %x does not contain coalesced header + payload", writes[0])
		}
	})

	t.Run("RaceWriteWithZeroDelayFlush", func(t *testing.T) {
		hdr := encodeTestTCPStreamRequest(t, "1.1.1.1:80")
		payload := []byte("GET / HTTP/1.1\r\n\r\n")
		want := append(append([]byte(nil), hdr...), payload...)

		for range 50 {
			raw := &recordWriteConn{}
			c := newTCPConnWithDelay(raw, "1.1.1.1:80", 0)
			if _, err := c.Write(payload); err != nil {
				t.Fatalf("Write: %v", err)
			}
			c.flushHeader()
			if err := c.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			var got []byte
			for _, w := range raw.snapshot() {
				got = append(got, w...)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("wire bytes = %x, want %x", got, want)
			}
		}
	})
}

func TestSmuxTCPCloseAndCloseWriteCancelFlush(t *testing.T) {
	t.Run("Close", func(t *testing.T) {
		raw := &recordWriteConn{}
		c := newTCPConnWithDelay(raw, "1.1.1.1:80", 200*time.Millisecond)
		if err := c.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		c.flushHeader()
		if got := len(raw.snapshot()); got != 0 {
			t.Fatalf("underlying write count after Close = %d, want 0", got)
		}
		if !raw.closed.Load() {
			t.Fatal("underlying Close was not called")
		}
		if _, err := c.Write([]byte("late")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Write after Close err = %v, want net.ErrClosed", err)
		}
	})

	t.Run("CloseWrite", func(t *testing.T) {
		raw := &recordWriteConn{}
		c := newTCPConnWithDelay(raw, "1.1.1.1:80", 200*time.Millisecond)
		defer c.Close()
		if err := c.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}
		c.flushHeader()
		if _, err := c.Write([]byte("after-fin")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Write after CloseWrite err = %v, want net.ErrClosed", err)
		}
		if got := len(raw.snapshot()); got != 0 {
			t.Fatalf("underlying write count after CloseWrite = %d, want 0", got)
		}
		if !raw.writeClosed.Load() {
			t.Fatal("underlying CloseWrite was not called")
		}
	})

	t.Run("CloseUnblocksInFlightFlush", func(t *testing.T) {
		raw := &blockingWriteConn{
			writeStarted: make(chan struct{}),
			writeDone:    make(chan struct{}),
			unblock:      make(chan struct{}),
		}
		c := newTCPConnWithDelay(raw, "1.1.1.1:80", 10*time.Millisecond)

		select {
		case <-raw.writeStarted:
		case <-time.After(time.Second):
			t.Fatal("flushHeader did not enter Write")
		}

		closed := make(chan error, 1)
		go func() {
			closed <- c.Close()
		}()
		select {
		case err := <-closed:
			if err != nil {
				t.Fatalf("Close: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("Close deadlocked while flushHeader was blocked in Write")
		}

		select {
		case <-raw.writeDone:
		case <-time.After(time.Second):
			t.Fatal("flushHeader goroutine did not exit Write after Close")
		}
	})
}

func TestSmuxFlushHeaderPhase2TimeoutMarksOnceWrite(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	cfg := *smuxcore.DefaultConfig
	cfg.Version = 2
	cfg.KeepAliveDisabled = true
	sess, err := smuxcore.Client(c1, &cfg)
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	defer sess.Close()

	// Drain only the 8-byte SYN so OpenStream succeeds, then stall c2 so
	// sendLoop blocks in Phase 2 after the StreamRequest frame is enqueued.
	synRead := make(chan struct{})
	go func() {
		var syn [8]byte
		_, _ = io.ReadFull(c2, syn[:])
		close(synRead)
	}()

	st, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	<-synRead

	const dest = "1.1.1.1:80"
	conn := &Conn{
		Conn: st,
		addr: dest,
	}
	if err := conn.SetWriteDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	conn.flushHeader()

	hdr := encodeTestTCPStreamRequest(t, dest)
	if got := st.BytesEnqueued(); got != uint32(len(hdr)) {
		t.Fatalf("BytesEnqueued = %d, want %d", got, len(hdr))
	}
	if !conn.onceWrite || conn.writeBroken {
		t.Fatalf("state after header-only Phase-2 timeout: onceWrite=%v writeBroken=%v, want true/false", conn.onceWrite, conn.writeBroken)
	}

	// Drain smux v2 cmdPSH frames from c2 so subsequent writes proceed.
	const cmdPSH byte = 2
	gotCh := make(chan []byte, 1)
	go func() {
		var out []byte
		var fh [8]byte
		for {
			if _, err := io.ReadFull(c2, fh[:]); err != nil {
				break
			}
			length := int(binary.LittleEndian.Uint16(fh[2:4]))
			if length == 0 {
				continue
			}
			body := make([]byte, length)
			if _, err := io.ReadFull(c2, body); err != nil {
				break
			}
			if fh[1] == cmdPSH {
				out = append(out, body...)
			}
		}
		gotCh <- out
	}()

	_ = conn.SetWriteDeadline(time.Time{})
	payload := []byte("after-flush")
	if n, err := conn.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("Write after header-only Phase-2 timeout = (%d, %v), want (%d, nil)", n, err, len(payload))
	}
	_ = conn.Close()
	_ = sess.Close()
	_ = c1.Close()

	want := append(append([]byte(nil), hdr...), payload...)
	select {
	case got := <-gotCh:
		if !bytes.Equal(got, want) {
			t.Fatalf("stream bytes = %x, want %x", got, want)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out draining smux frames")
	}
}

func TestSmuxListenPacketDoesNotArmFlushTimer(t *testing.T) {
	addr := startTestSingMuxServer(t, testSingMuxServerOpts{}, nil, nil)
	d := &Smux{Dialer: &countingDialer{addr: addr}, Protocol: "smux"}
	defer d.Disconnect()

	pc, err := d.ListenPacket(context.Background(), "")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()

	u, ok := pc.(*UDPConn)
	if !ok {
		t.Fatalf("ListenPacket returned %T, want *UDPConn", pc)
	}
	if u.hasFlushTimer.Load() || u.flushTimer != nil {
		t.Fatalf("UDPConn must not arm flush timer (hasFlushTimer=%v, flushTimer=%v)", u.hasFlushTimer.Load(), u.flushTimer)
	}
}
