package protocol

import (
	"sync"
	"testing"
	"time"
)

func TestDeadlineTimerReuseZeroAllocs(t *testing.T) {
	d := MakeDeadline()
	// Prime the timer once.
	d.Set(time.Now().Add(time.Hour))
	defer d.Set(time.Time{})

	future := time.Now().Add(time.Hour)
	allocs := testing.AllocsPerRun(200, func() {
		d.Set(future)
	})
	if allocs != 0 {
		t.Fatalf("Set(future) -> Set(future) allocated %v times/op, want 0", allocs)
	}

	allocs = testing.AllocsPerRun(200, func() {
		d.Set(time.Time{})
		d.Set(future)
	})
	if allocs != 0 {
		t.Fatalf("Set(future) -> Set(zero) -> Set(future) allocated %v times/op, want 0", allocs)
	}
}

func TestDeadlineStateTransitions(t *testing.T) {
	d := MakeDeadline()

	// Future deadline must not be closed immediately, then must close on expiry.
	d.Set(time.Now().Add(20 * time.Millisecond))
	select {
	case <-d.Wait():
		t.Fatal("deadline closed prematurely")
	default:
	}
	select {
	case <-d.Wait():
	case <-time.After(time.Second):
		t.Fatal("deadline did not fire")
	}

	// Refreshing after expiry must provide a fresh open channel.
	d.Set(time.Now().Add(time.Hour))
	select {
	case <-d.Wait():
		t.Fatal("refreshed deadline already closed")
	default:
	}

	// Clearing via zero must keep the channel open.
	d.Set(time.Time{})
	select {
	case <-d.Wait():
		t.Fatal("cleared deadline unexpectedly closed")
	default:
	}

	// Past deadline must close immediately.
	d.Set(time.Now().Add(-time.Second))
	select {
	case <-d.Wait():
	default:
		t.Fatal("past deadline did not close immediately")
	}

	// Repeated past deadline must not panic (double close).
	d.Set(time.Now().Add(-time.Second))

	// Refreshing after past deadline must produce a new open channel.
	d.Set(time.Time{})
	select {
	case <-d.Wait():
		t.Fatal("cleared deadline after past remained closed")
	default:
	}

	// Concurrent Set and Wait under -race.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				switch i % 4 {
				case 0:
					d.Set(time.Now().Add(time.Millisecond))
				case 1:
					d.Set(time.Now().Add(time.Hour))
				case 2:
					d.Set(time.Time{})
				case 3:
					d.Set(time.Now().Add(-time.Millisecond))
				}
				_ = d.Wait()
			}
		}()
	}
	wg.Wait()
	d.Set(time.Time{})
}
