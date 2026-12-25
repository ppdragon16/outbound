package clientring

import (
	"context"
	"errors"
	"sync"
	"testing"
)

func TestRingReopenAfterClose(t *testing.T) {
	created := 0
	closed := 0
	r := New(
		func(cb func(int64)) int {
			created++
			return created
		},
		func(int, func()) {},
		func(int) error {
			closed++
			return nil
		},
		1,
		func(error) bool { return false },
	)

	var got1 int
	if err := r.TryNextContext(context.Background(), func(n *Node[int]) error {
		got1 = n.Client
		return nil
	}); err != nil {
		t.Fatalf("first TryNextContext failed: %v", err)
	}
	if got1 != 1 {
		t.Fatalf("got client %d, want 1", got1)
	}

	if err := r.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if closed != 1 {
		t.Fatalf("closed = %d, want 1", closed)
	}

	if err := r.TryNextContext(context.Background(), func(*Node[int]) error { return nil }); !errors.Is(err, ErrRingClosed) {
		t.Fatalf("TryNextContext after Close = %v, want ErrRingClosed", err)
	}

	r.Reopen()
	var got2 int
	if err := r.TryNextContext(context.Background(), func(n *Node[int]) error {
		got2 = n.Client
		return nil
	}); err != nil {
		t.Fatalf("TryNextContext after Reopen failed: %v", err)
	}
	if got2 != 2 {
		t.Fatalf("got client %d after Reopen, want 2", got2)
	}
}

func TestRingCloseConcurrentWithReopenDoesNotLeakOrCloseNewClients(t *testing.T) {
	var mu sync.Mutex
	created := 0
	closedIDs := map[int]int{}
	inFirstClose := make(chan struct{})
	releaseFirstClose := make(chan struct{})

	errFailover := errors.New("failover")
	r := New(
		func(cb func(int64)) int {
			mu.Lock()
			created++
			id := created
			mu.Unlock()
			return id
		},
		func(int, func()) {},
		func(id int) error {
			if id == 1 {
				close(inFirstClose)
				<-releaseFirstClose
			}
			mu.Lock()
			closedIDs[id]++
			mu.Unlock()
			return nil
		},
		2,
		func(err error) bool { return errors.Is(err, errFailover) },
	)

	// Populate client 1, then failover past client 1 to populate client 2 so
	// both clients are live in the ring before Close() runs.
	if err := r.TryNextContext(context.Background(), func(*Node[int]) error {
		return nil
	}); err != nil {
		t.Fatalf("populate client 1: %v", err)
	}
	if err := r.TryNextContext(context.Background(), func(n *Node[int]) error {
		if n.Client == 1 {
			return errFailover
		}
		return nil
	}); err != nil {
		t.Fatalf("populate client 2: %v", err)
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- r.Close()
	}()

	// Wait until Close is inside r.close(client 1) with permit released.
	<-inFirstClose

	// Reopen and insert client 3 while Close is mid-teardown.
	r.Reopen()
	var got3 int
	if err := r.TryNextContext(context.Background(), func(n *Node[int]) error {
		got3 = n.Client
		return nil
	}); err != nil {
		t.Fatalf("TryNextContext after concurrent Reopen: %v", err)
	}
	if got3 != 3 {
		t.Fatalf("got client %d after concurrent Reopen, want 3", got3)
	}

	close(releaseFirstClose)
	if err := <-closeDone; err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Both old clients (1 & 2) must be closed, while new client 3 must remain live in the ring.
	mu.Lock()
	c1, c2, c3 := closedIDs[1], closedIDs[2], closedIDs[3]
	mu.Unlock()
	if c1 != 1 || c2 != 1 || c3 != 0 {
		t.Fatalf("closed counts = {1:%d, 2:%d, 3:%d}, want {1:1, 2:1, 3:0}", c1, c2, c3)
	}
	var gotAfter int
	if err := r.TryNextContext(context.Background(), func(n *Node[int]) error {
		gotAfter = n.Client
		return nil
	}); err != nil || gotAfter != 3 {
		t.Fatalf("ring after concurrent Close/Reopen returned (%d, %v), want live client 3", gotAfter, err)
	}
}
