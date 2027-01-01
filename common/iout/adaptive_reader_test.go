package iout

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/daeuniverse/outbound/pool"
)

// chunkReader delivers a fixed blob in chunks, recording the size of every
// read request it receives.
type chunkReader struct {
	data    []byte
	reqs    []int
	maxReq  int
	maxReqN int
}

func (c *chunkReader) Read(p []byte) (int, error) {
	c.reqs = append(c.reqs, len(p))
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.data)
	c.data = c.data[n:]
	if n > c.maxReqN {
		c.maxReqN = n
	}
	return n, nil
}

// The reader must start small, grow only on evidence of full fills, cap at
// maxAdaptiveReadBufferSize, stash remainder bytes across Reads, and bypass
// the buffer for caller slices at least as large as the buffer.
func TestFrameReaderAdaptiveGrowthAndRemainder(t *testing.T) {
	// 8 frames of 1200B arriving in one kernel gulp: with a 2KiB start size
	// the first fill fills fully -> grow -> subsequent fills absorb more.
	blob := bytes.Repeat([]byte{0xAB}, 8*1200)
	cr := &chunkReader{data: append([]byte{}, blob...)}
	r := NewAdaptiveReader(cr)

	if len(r.buf) != minAdaptiveReadBufferSize {
		t.Fatalf("initial buffer = %d, want %d", len(r.buf), minAdaptiveReadBufferSize)
	}

	var got []byte
	var grownAt int
	for len(got) < len(blob) {
		capBefore := len(r.buf)
		p := make([]byte, 1200)
		n, err := r.Read(p)
		if err != nil && err != io.EOF {
			t.Fatal(err)
		}
		got = append(got, p[:n]...)
		if len(r.buf) > capBefore {
			grownAt = len(got)
		}
	}
	if !bytes.Equal(got, blob) {
		t.Fatal("streamed bytes mismatch")
	}
	if len(r.buf) == minAdaptiveReadBufferSize {
		t.Fatal("buffer never grew despite sustained full fills")
	}
	if len(r.buf) > maxAdaptiveReadBufferSize {
		t.Fatalf("buffer grew past cap: %d", len(r.buf))
	}
	if grownAt == 0 {
		t.Fatal("growth happened but was not observed")
	}

	// Bypass: a caller slice >= buffer capacity reads straight into it (the
	// recorded request len equals the slice size and the buffer stays put).
	cr2 := &chunkReader{data: bytes.Repeat([]byte{0xCD}, 40000)}
	r2 := NewAdaptiveReader(cr2)
	// Prime a full fill so lastFillFull is set, then drain the stash so the
	// buffer is empty.
	if _, err := r2.Read(make([]byte, 8)); err != nil {
		t.Fatal(err)
	}
	if !r2.lastFillFull {
		t.Fatal("expected a full fill on first small read")
	}
	for r2.start < r2.end {
		if _, err := r2.Read(make([]byte, 700)); err != nil {
			t.Fatal(err)
		}
	}
	// Bypass: an empty buffer + caller slice >= buffer capacity reads
	// straight into the slice (one syscall, recorded request len equals the
	// slice size), leaves the buffer untouched, and preserves lastFillFull
	// when the bypass read actually returned at least len(r.buf) bytes.
	before := len(r2.buf)
	if _, err := r2.Read(make([]byte, maxAdaptiveReadBufferSize)); err != nil {
		t.Fatal(err)
	}
	if got := cr2.reqs[len(cr2.reqs)-1]; got != maxAdaptiveReadBufferSize {
		t.Fatalf("last read request = %d, want direct bypass of %d", got, maxAdaptiveReadBufferSize)
	}
	if len(r2.buf) != before {
		t.Fatalf("bypass read grew the buffer: %d", len(r2.buf))
	}
	if !r2.lastFillFull {
		t.Fatal("full bypass read must preserve lastFillFull for alternating header+payload bulk growth")
	}
	_ = cr.maxReq
}

// Alternating small header reads and large payload bypass reads must still
// grow the internal buffer so headers benefit from read coalescing under bulk
// traffic.
func TestFrameReaderAlternatingHeaderPayloadGrows(t *testing.T) {
	cr := &chunkReader{data: bytes.Repeat([]byte{0x42}, 1<<20)}
	r := NewAdaptiveReader(cr)
	defer r.Release()

	hdr := make([]byte, 8)
	payload := make([]byte, 16384)
	for range 8 {
		if _, err := r.Read(hdr); err != nil {
			t.Fatal(err)
		}
		for r.start < r.end {
			if _, err := r.Read(make([]byte, r.end-r.start)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := r.Read(payload); err != nil {
			t.Fatal(err)
		}
	}
	if len(r.buf) <= minAdaptiveReadBufferSize {
		t.Fatalf("buffer did not grow under alternating header+payload reads: %d", len(r.buf))
	}
}

// A session that was busy once must not pin a large buffer forever: small
// fills halve the buffer one step at a time, back to the starting size.
func TestFrameReaderShrinksWhenIdle(t *testing.T) {
	payload := bytes.Repeat([]byte{0x5A}, 8)
	cr := &chunkReader{data: append([]byte{}, payload...)}
	r := NewAdaptiveReader(cr)
	// Pretend a past burst grew the buffer to the cap.
	pool.PutBuffer(r.buf)
	r.buf = pool.GetBuffer(maxAdaptiveReadBufferSize)

	// With 4-read shrink hysteresis, 4 halvings (32K -> 16K -> 8K -> 4K -> 2K)
	// require 4 * adaptiveShrinkHysteresis consecutive quiet reads.
	const maxReads = 4*adaptiveShrinkHysteresis + 2
	for iter := 0; iter < maxReads && r.buf != nil && len(r.buf) > minAdaptiveReadBufferSize; iter++ {
		p := make([]byte, 8)
		n, err := r.Read(p)
		if err != nil && err != io.EOF {
			t.Fatal(err)
		}
		if n > 0 && !bytes.Equal(p[:n], payload[:n]) {
			t.Fatalf("corrupted payload after shrink: %x", p[:n])
		}
	}
	if len(r.buf) != minAdaptiveReadBufferSize {
		t.Fatalf("idle buffer = %d, want %d", len(r.buf), minAdaptiveReadBufferSize)
	}
	r.Release()
}

type singleChunkEOFReader struct {
	data []byte
	err  error
	done bool
}

func (r *singleChunkEOFReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	n := copy(p, r.data)
	return n, r.err
}

func TestAdaptiveReaderPreservesTailBytesOnEOF(t *testing.T) {
	payload := bytes.Repeat([]byte("abcdefghij"), 10) // 100 bytes
	src := &singleChunkEOFReader{data: payload, err: io.EOF}
	ar := NewAdaptiveReader(src)
	defer ar.Release()

	var got []byte
	buf := make([]byte, 30)
	for {
		n, err := ar.Read(buf)
		if n > 0 {
			got = append(got, buf[:n]...)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("read %d bytes (%q), want %d bytes (%q)", len(got), got, len(payload), payload)
	}
}

func TestAdaptiveReaderReleaseIfEmpty(t *testing.T) {
	// Empty reader releases its buffer.
	rEmpty := NewAdaptiveReader(&chunkReader{})
	if !rEmpty.ReleaseIfEmpty() {
		t.Fatal("expected ReleaseIfEmpty to return true on empty reader")
	}
	if rEmpty.buf != nil {
		t.Fatal("expected buf to be nil after ReleaseIfEmpty")
	}

	// Reader with unread buffered bytes does not release.
	rUnread := NewAdaptiveReader(&chunkReader{data: []byte("abcdef")})
	var one [1]byte
	if n, err := rUnread.Read(one[:]); err != nil || n != 1 {
		t.Fatalf("initial read got (%d, %v), want (1, nil)", n, err)
	}
	if rUnread.ReleaseIfEmpty() {
		t.Fatal("expected ReleaseIfEmpty to return false with unread bytes")
	}
	if rUnread.buf == nil {
		t.Fatal("expected buf to remain allocated with unread bytes")
	}
	rest, err := io.ReadAll(rUnread)
	if err != nil || string(rest) != "bcdef" {
		t.Fatalf("drain got (%q, %v), want (%q, nil)", rest, err, "bcdef")
	}
	if !rUnread.ReleaseIfEmpty() {
		t.Fatal("expected ReleaseIfEmpty to return true after draining unread bytes")
	}

	// Reader with deferred pendingErr does not release.
	sentinel := errors.New("deferred boom")
	rErr := NewAdaptiveReader(&singleChunkEOFReader{data: []byte("hi"), err: sentinel})
	rErr.pendingErr = sentinel
	if rErr.ReleaseIfEmpty() {
		t.Fatal("expected ReleaseIfEmpty to return false with pendingErr")
	}
	if rErr.buf == nil {
		t.Fatal("expected buf to remain allocated with pendingErr")
	}
	if _, err := rErr.Read(one[:]); !errors.Is(err, sentinel) {
		t.Fatalf("Read after ReleaseIfEmpty got err=%v, want %v", err, sentinel)
	}
	if !rErr.ReleaseIfEmpty() {
		t.Fatal("expected ReleaseIfEmpty to return true after pendingErr consumed")
	}
}
