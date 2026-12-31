package smux

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	smuxcore "github.com/daeuniverse/outbound/transport/smux/smux"
)

type failFirstWriteConn struct {
	net.Conn
	failedOnce bool
	buf        bytes.Buffer
}

func (c *failFirstWriteConn) Write(p []byte) (int, error) {
	if !c.failedOnce {
		c.failedOnce = true
		return 0, errors.New("temporary write error")
	}
	return c.buf.Write(p)
}
func (c *failFirstWriteConn) Read([]byte) (int, error)         { return 0, nil }
func (c *failFirstWriteConn) Close() error                     { return nil }
func (c *failFirstWriteConn) LocalAddr() net.Addr              { return nil }
func (c *failFirstWriteConn) RemoteAddr() net.Addr             { return nil }
func (c *failFirstWriteConn) SetDeadline(time.Time) error      { return nil }
func (c *failFirstWriteConn) SetReadDeadline(time.Time) error  { return nil }
func (c *failFirstWriteConn) SetWriteDeadline(time.Time) error { return nil }

func TestSmuxConnFailedFirstWriteReturnsZeroAndRetries(t *testing.T) {
	raw := &failFirstWriteConn{}
	c := &Conn{
		Conn: raw,
		addr: "1.1.1.1:80",
	}
	n, err := c.Write([]byte("hello"))
	if err == nil || n != 0 {
		t.Fatalf("first Write = (%d, %v), want (0, error)", n, err)
	}
	if c.onceWrite {
		t.Fatal("onceWrite must stay false when initial write failed with 0 bytes written")
	}
	n, err = c.Write([]byte("hello"))
	if err != nil || n != 5 {
		t.Fatalf("retry Write = (%d, %v), want (5, nil)", n, err)
	}
	if !bytes.HasSuffix(raw.buf.Bytes(), []byte("hello")) {
		t.Fatalf("retry buffer %x missing payload suffix", raw.buf.Bytes())
	}
}

func TestSmuxConnPhase2TimeoutPoisonsAgainstDuplicateStreamRequest(t *testing.T) {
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
	// sendLoop blocks in Phase 2 after the frame is enqueued in s.shaper.
	synRead := make(chan struct{})
	go func() {
		var syn [8]byte
		_, _ = c2.Read(syn[:])
		close(synRead)
	}()

	st, err := sess.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	<-synRead

	conn := &Conn{
		Conn: st,
		addr: "1.1.1.1:80",
	}
	if err := conn.SetWriteDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	if n, err := conn.Write([]byte("hello")); !errors.Is(err, smuxcore.ErrTimeout) || n != 0 {
		t.Fatalf("Phase-2 timeout Write = (%d, %v), want (0, ErrTimeout)", n, err)
	}
	if st.BytesEnqueued() == 0 {
		t.Fatal("expected frame to have been enqueued into shaper before Phase-2 timeout")
	}

	// Clearing deadline and retrying must fail with net.ErrClosed rather than
	// transmitting a duplicate StreamRequest header.
	_ = conn.SetWriteDeadline(time.Time{})
	if _, err := conn.Write([]byte("hello")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("retry Write after Phase-2 timeout err = %v, want net.ErrClosed", err)
	}
}

func TestSmuxGetSessionFallbackRespectsCancelledContext(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	cfg := *smuxcore.DefaultConfig
	cfg.KeepAliveDisabled = true
	sess, err := smuxcore.Client(c1, &cfg)
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	defer sess.Close()

	dialEntered := make(chan struct{})
	releaseDial := make(chan struct{})
	d := &Smux{
		MaxDialing:  4,
		Concurrency: 16,
		Dialer: &funcDialer{
			dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				close(dialEntered)
				<-releaseDial
				return nil, ctx.Err()
			},
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	// Start dial with no sessions present so it enters dialSession(ctx).
	gotErr := make(chan error, 1)
	go func() {
		_, err := d.getSession(ctx)
		gotErr <- err
	}()
	<-dialEntered

	// While dialSession is in flight, a sibling dial registers a healthy session,
	// and caller's ctx is cancelled.
	d.mu.Lock()
	d.sessions = append(d.sessions, &pooledSession{muxSession: wrapSmuxSession(sess)})
	d.mu.Unlock()
	cancel()
	close(releaseDial)

	select {
	case err := <-gotErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("getSession err = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("getSession did not return after dial cancellation")
	}
}

type funcDialer struct {
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (*funcDialer) Alive() bool       { return true }
func (*funcDialer) Connect() error    { return nil }
func (*funcDialer) Disconnect() error { return nil }
func (f *funcDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f.dial(ctx, network, addr)
}
func (*funcDialer) ListenPacket(ctx context.Context, address string) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}
