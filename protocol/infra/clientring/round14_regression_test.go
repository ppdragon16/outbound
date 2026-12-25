package clientring

import (
	"context"
	"errors"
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
