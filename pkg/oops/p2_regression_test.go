package oops

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestErrorfDoesNotDuplicateWrappedErrorText(t *testing.T) {
	base := errors.New("connection refused")
	err := Errorf("dial failed: %w", base)
	if !errors.Is(err, base) {
		t.Fatalf("errors.Is failed for %v", err)
	}
	if count := strings.Count(err.Error(), "connection refused"); count != 1 {
		t.Fatalf("wrapped error text appeared %d times in %q, want 1", count, err.Error())
	}
}

func TestBuilderTagsAndWithDoNotAliasBackingArray(t *testing.T) {
	base := In("svc").With("a", 1, "b", 2) // cap > len after growth
	// Force extra capacity in base.attrs to expose unclipped append aliasing.
	base = base.Tags("t1")

	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		errs[0] = base.With("k", "left").New("e1")
	}()
	go func() {
		defer wg.Done()
		errs[1] = base.With("k", "right").New("e2")
	}()
	wg.Wait()

	if !strings.Contains(errs[0].Error(), "k=left") || strings.Contains(errs[0].Error(), "k=right") {
		t.Fatalf("left builder polluted: %q", errs[0].Error())
	}
	if !strings.Contains(errs[1].Error(), "k=right") || strings.Contains(errs[1].Error(), "k=left") {
		t.Fatalf("right builder polluted: %q", errs[1].Error())
	}
}
