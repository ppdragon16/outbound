package common

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestInvokeCancelNoRaceOrGoroutineLeak(t *testing.T) {
	for i := 0; i < 20; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		release := make(chan struct{})
		exited := make(chan struct{})
		var cbCalled atomic.Bool

		go func() {
			time.Sleep(time.Millisecond)
			cancel()
		}()

		_, err := Invoke(ctx, func() (int, error) {
			defer close(exited)
			<-release
			return 42, nil
		}, func() {
			cbCalled.Store(true)
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Invoke err = %v, want context.Canceled", err)
		}
		if !cbCalled.Load() {
			t.Fatal("callback was not called on cancel")
		}

		// Once fn finishes, its goroutine must exit without blocking on resChan.
		close(release)
		select {
		case <-exited:
		case <-time.After(2 * time.Second):
			t.Fatal("Invoke worker goroutine leaked after context cancellation")
		}
	}

	// Normal success path.
	v, err := Invoke(context.Background(), func() (string, error) {
		return "ok", nil
	}, nil)
	if err != nil || v != "ok" {
		t.Fatalf("Invoke = (%q, %v), want (%q, nil)", v, err, "ok")
	}
}
