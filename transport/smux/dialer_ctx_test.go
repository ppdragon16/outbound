package smux

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// failingDialer models an unreachable node: every session dial fails at once.
type failingDialer struct {
	calls int
}

func (*failingDialer) Alive() bool       { return true }
func (*failingDialer) Connect() error    { return nil }
func (*failingDialer) Disconnect() error { return nil }
func (f *failingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	f.calls++
	return nil, errors.New("node unreachable")
}
func (f *failingDialer) ListenPacket(ctx context.Context, address string) (net.PacketConn, error) {
	f.calls++
	return nil, errors.New("node unreachable")
}

// hangingDialer never completes its dial and deliberately ignores ctx, which is
// what a half-dead peer (TCP accepted, handshake never finishes) looks like.
type hangingDialer struct{ release chan struct{} }

func (h *hangingDialer) Alive() bool       { return true }
func (h *hangingDialer) Connect() error    { return nil }
func (h *hangingDialer) Disconnect() error { return nil }
func (h *hangingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	<-h.release
	return nil, errors.New("released")
}
func (h *hangingDialer) ListenPacket(ctx context.Context, address string) (net.PacketConn, error) {
	<-h.release
	return nil, errors.New("released")
}

func dialWithWatchdog(t *testing.T, s *Smux, ctx context.Context) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := s.DialContext(ctx, "tcp", "example.com:443")
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		return errDialDidNotReturn
	}
}

var errDialDidNotReturn = errors.New("DialContext did not return")

// TestDialContextHonoursContextWhenEverySessionDialFails verifies that when
// session dialing fails, DialContext returns the dial error promptly without
// spinning in a tight retry loop, and honours an already-cancelled context.
func TestDialContextHonoursContextWhenEverySessionDialFails(t *testing.T) {
	fd := &failingDialer{}
	s := &Smux{Dialer: fd}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	err := dialWithWatchdog(t, s, ctx)
	if errors.Is(err, errDialDidNotReturn) {
		t.Fatal("DialContext never returned although every dial failed")
	}
	if err == nil {
		t.Fatal("DialContext returned nil error on failingDialer")
	}
	if fd.calls != 1 {
		t.Fatalf("failingDialer called %d times, want 1 (no tight spin)", fd.calls)
	}

	cancelledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if err := dialWithWatchdog(t, s, cancelledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("DialContext on cancelled ctx returned %v, want context.Canceled", err)
	}
}

// TestDialContextHonoursContextWhileWaitingForADialSlot pins the second wait
// site: with the dial slots occupied by a hung handshake, a waiter parked in
// dialCond.Wait() was only woken by a dial completion (and checked ctx only
// before waiting), so a bounded context could not bound it either.
func TestDialContextHonoursContextWhileWaitingForADialSlot(t *testing.T) {
	h := &hangingDialer{release: make(chan struct{})}
	defer close(h.release)
	s := &Smux{Dialer: h, MaxDialing: 1}

	// Occupy the only dial slot with a dial that never finishes.
	go func() {
		_, _ = s.DialContext(context.Background(), "tcp", "example.com:443")
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		s.mu.Lock()
		dialing := s.dialing
		s.mu.Unlock()
		if dialing >= 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	err := dialWithWatchdog(t, s, ctx)
	if errors.Is(err, errDialDidNotReturn) {
		t.Fatal("DialContext never returned while waiting for a dial slot, although its context expired")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("DialContext returned %v, want context.DeadlineExceeded", err)
	}
}
