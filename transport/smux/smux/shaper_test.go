package smux

import "testing"

func mkWriteRequest(sid uint32) writeRequest {
	return writeRequest{
		class:  CLSDATA,
		frame:  Frame{sid: sid},
		result: make(chan writeResult, 1),
	}
}

func TestShaperQueueRoundRobin(t *testing.T) {
	sq := NewShaperQueue()
	sq.Push(mkWriteRequest(1))
	sq.Push(mkWriteRequest(1))
	sq.Push(mkWriteRequest(2))
	sq.Push(mkWriteRequest(3))

	if sq.Len() != 4 {
		t.Fatalf("Len() = %d, want 4", sq.Len())
	}

	// Expect round-robin: 1, 2, 3, then the second request of sid 1.
	want := []uint32{1, 2, 3, 1}
	for i, w := range want {
		req, ok := sq.Pop()
		if !ok {
			t.Fatalf("Pop() #%d not ok", i)
		}
		if req.frame.sid != w {
			t.Fatalf("Pop() #%d = sid %d, want %d", i, req.frame.sid, w)
		}
	}

	if !sq.IsEmpty() {
		t.Fatal("IsEmpty() = false, want true")
	}
	if _, ok := sq.Pop(); ok {
		t.Fatal("Pop() on empty returned ok")
	}
}

func TestShaperQueueDrainMany(t *testing.T) {
	sq := NewShaperQueue()
	const n = 1000
	for sid := uint32(1); sid <= n; sid++ {
		sq.Push(mkWriteRequest(sid))
	}

	seen := make(map[uint32]bool, n)
	for i := 0; i < n; i++ {
		req, ok := sq.Pop()
		if !ok {
			t.Fatalf("Pop() #%d not ok", i)
		}
		if seen[req.frame.sid] {
			t.Fatalf("sid %d popped twice", req.frame.sid)
		}
		seen[req.frame.sid] = true
	}

	if !sq.IsEmpty() {
		t.Fatal("IsEmpty() = false after draining")
	}
	if _, ok := sq.Pop(); ok {
		t.Fatal("Pop() on empty returned ok")
	}
}

// TestShaperQueueSidZero ensures sid == 0 (used by cmdNOP keepalives) is
// scheduled and popped like any other stream rather than treated as a tombstone.
func TestShaperQueueSidZero(t *testing.T) {
	sq := NewShaperQueue()

	// Exercise sid == 0 alongside regular streams and trigger compact().
	for i := 0; i < 32; i++ {
		sq.Push(writeRequest{
			class:  CLSCTRL,
			frame:  newFrame(1, cmdNOP, 0),
			result: make(chan writeResult, 1),
		})
		sq.Push(mkWriteRequest(uint32(i + 1)))

		req1, ok1 := sq.Pop()
		req2, ok2 := sq.Pop()
		if !ok1 || !ok2 {
			t.Fatalf("iter %d: Pop failed (%v, %v)", i, ok1, ok2)
		}
		if req1.frame.sid != 0 && req2.frame.sid != 0 {
			t.Fatalf("iter %d: sid 0 was never popped (got %d, %d)", i, req1.frame.sid, req2.frame.sid)
		}
	}

	if !sq.IsEmpty() || sq.Len() != 0 {
		t.Fatalf("queue not empty after draining sid 0: len=%d", sq.Len())
	}
}
