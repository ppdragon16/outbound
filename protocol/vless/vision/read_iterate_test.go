// SPDX-License-Identifier: AGPL-3.0-only

package vision

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/google/uuid"
)

// streamOverlay serves a fixed byte stream to the vision read path and then
// blocks with EOF, the way a TLS record layer would after the last record.
type streamOverlay struct{ r *bytes.Reader }

func (s *streamOverlay) Read(p []byte) (int, error)       { return s.r.Read(p) }
func (s *streamOverlay) Write(p []byte) (int, error)      { return len(p), nil }
func (s *streamOverlay) Close() error                     { return nil }
func (s *streamOverlay) LocalAddr() net.Addr              { return nil }
func (s *streamOverlay) RemoteAddr() net.Addr             { return nil }
func (s *streamOverlay) SetDeadline(time.Time) error      { return nil }
func (s *streamOverlay) SetReadDeadline(time.Time) error  { return nil }
func (s *streamOverlay) SetWriteDeadline(time.Time) error { return nil }

// paddingOnlyFrame builds a continue frame that carries no payload: command
// continue, contentLen 0, paddingLen 0. Servers emit these while a write is
// still being assembled, and the reader must consume them without recursing.
func paddingOnlyFrame() []byte {
	f := make([]byte, PaddingHeaderLen-len(uuid.Nil))
	f[0] = commandPaddingContinue
	binary.BigEndian.PutUint16(f[1:], 0) // contentLen
	binary.BigEndian.PutUint16(f[3:], 0) // paddingLen
	return f
}

// contentFrame builds a continue frame carrying payload plus trailing padding.
func contentFrame(payload []byte, padding int) []byte {
	f := make([]byte, PaddingHeaderLen-len(uuid.Nil))
	f[0] = commandPaddingContinue
	binary.BigEndian.PutUint16(f[1:], uint16(len(payload)))
	binary.BigEndian.PutUint16(f[3:], uint16(padding))
	f = append(f, payload...)
	f = append(f, make([]byte, padding)...)
	return f
}

// TestVisionReadIteratesPaddingOnlyFrames pins the read loop's contract: a run
// of empty continue frames is consumed in one Read call and the payload of the
// following frame is what the caller gets.
//
// The loop replaced a `return vc.read(b)` recursion, where each empty frame
// grew the goroutine stack one level: a peer that sent them in bulk could
// overflow the stack and crash the daemon. The count here is small (it must run
// fast); the point of the test is that every frame is consumed in one call with
// the right skipping, which is what the loop guarantees at any count.
func TestVisionReadIteratesPaddingOnlyFrames(t *testing.T) {
	const emptyFrames = 1000
	var stream bytes.Buffer
	for i := 0; i < emptyFrames; i++ {
		stream.Write(paddingOnlyFrame())
	}
	stream.Write(contentFrame([]byte("ABCD"), 2))

	overlay := &streamOverlay{r: bytes.NewReader(stream.Bytes())}
	vc := &Conn{overlayConn: overlay, userUUID: make([]byte, 16)}
	vc.reader.vision = vc

	buf := make([]byte, 64)
	n, err := vc.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got := string(buf[:n]); got != "ABCD" {
		t.Fatalf("payload = %q, want %q", got, "ABCD")
	}

	// The two trailing padding bytes from the last frame are skipped before
	// the next payload, which also proves the skip state survives Read calls.
	stream.Write(contentFrame([]byte("EF"), 0))
	overlay.r = bytes.NewReader(stream.Bytes()[overlay.r.Size()-int64(overlay.r.Len()):])
	n, err = vc.Read(buf)
	if err != nil {
		t.Fatalf("Read after padding: %v", err)
	}
	if got := string(buf[:n]); got != "EF" {
		t.Fatalf("payload after padding = %q, want %q", got, "EF")
	}
}

// TestVisionReadPaddingRemainderIsTracked pins the decrement of
// readRemainingPadding: the skip must advance by the bytes actually discarded
// and leave the count at zero before the next frame is parsed.
func TestVisionReadPaddingRemainderIsTracked(t *testing.T) {
	stream := append([]byte{0xAA, 0xBB, 0xCC}, contentFrame([]byte("ok"), 0)...)
	overlay := &streamOverlay{r: bytes.NewReader(stream)}
	vc := &Conn{overlayConn: overlay, userUUID: make([]byte, 16)}
	vc.reader.vision = vc
	vc.readLastCommand = commandPaddingContinue
	vc.readRemainingPadding = 3

	buf := make([]byte, 8)
	n, err := vc.Read(buf)
	if err != nil && err != io.EOF {
		t.Fatalf("Read: %v", err)
	}
	if got := string(buf[:n]); got != "ok" {
		t.Fatalf("payload = %q, want %q (3 padding bytes skipped first)", got, "ok")
	}
	if vc.readRemainingPadding != 0 {
		t.Fatalf("readRemainingPadding = %d, want 0 after the skip", vc.readRemainingPadding)
	}
}

type zeroProgressOverlay struct {
	streamOverlay
	calls int
}

func (z *zeroProgressOverlay) Read(p []byte) (int, error) {
	z.calls++
	return 0, nil
}

type shortReadOverlay struct {
	data []byte
	pos  int
}

func (s *shortReadOverlay) Read(p []byte) (int, error) {
	if s.pos >= len(s.data) {
		return 0, io.EOF
	}
	n := min(len(p), 3, len(s.data)-s.pos)
	copy(p, s.data[s.pos:s.pos+n])
	s.pos += n
	return n, nil
}
func (s *shortReadOverlay) Write(p []byte) (int, error)      { return len(p), nil }
func (s *shortReadOverlay) Close() error                     { return nil }
func (s *shortReadOverlay) LocalAddr() net.Addr              { return nil }
func (s *shortReadOverlay) RemoteAddr() net.Addr             { return nil }
func (s *shortReadOverlay) SetDeadline(time.Time) error      { return nil }
func (s *shortReadOverlay) SetReadDeadline(time.Time) error  { return nil }
func (s *shortReadOverlay) SetWriteDeadline(time.Time) error { return nil }

func TestVisionReadPaddingDiscardEdgeCases(t *testing.T) {
	t.Run("padding larger than caller buffer with short reads", func(t *testing.T) {
		stream := append(bytes.Repeat([]byte{0xEE}, 500), contentFrame([]byte("Z!"), 0)...)
		overlay := &shortReadOverlay{data: stream}
		vc := &Conn{overlayConn: overlay, userUUID: make([]byte, 16)}
		vc.reader.vision = vc
		vc.readLastCommand = commandPaddingContinue
		vc.readRemainingPadding = 500

		buf := make([]byte, 16)
		n, err := vc.Read(buf)
		if err != nil && err != io.EOF {
			t.Fatalf("Read: %v", err)
		}
		if got := string(buf[:n]); got != "Z!" {
			t.Fatalf("payload = %q, want %q", got, "Z!")
		}
		if vc.readRemainingPadding != 0 {
			t.Fatalf("readRemainingPadding = %d, want 0", vc.readRemainingPadding)
		}
	})

	t.Run("zero-length caller buffer uses stack scratch", func(t *testing.T) {
		stream := append(bytes.Repeat([]byte{0xAA}, 300), contentFrame([]byte("OK"), 0)...)
		overlay := &streamOverlay{r: bytes.NewReader(stream)}
		vc := &Conn{overlayConn: overlay, userUUID: make([]byte, 16)}
		vc.reader.vision = vc
		vc.readLastCommand = commandPaddingContinue
		vc.readRemainingPadding = 300

		n, err := vc.Read(nil)
		if err != nil {
			t.Fatalf("Read(nil): %v", err)
		}
		if n != 0 || vc.readRemainingPadding != 0 || vc.readRemainingContent != 2 {
			t.Fatalf("after Read(nil): n=%d pad=%d content=%d", n, vc.readRemainingPadding, vc.readRemainingContent)
		}
		buf := make([]byte, 4)
		n, err = vc.Read(buf)
		if err != nil && err != io.EOF {
			t.Fatalf("Read(buf): %v", err)
		}
		if got := string(buf[:n]); got != "OK" {
			t.Fatalf("payload = %q, want %q", got, "OK")
		}
	})

	t.Run("no progress returns ErrNoProgress", func(t *testing.T) {
		overlay := &zeroProgressOverlay{}
		vc := &Conn{overlayConn: overlay, userUUID: make([]byte, 16)}
		vc.reader.vision = vc
		vc.readLastCommand = commandPaddingContinue
		vc.readRemainingPadding = 10

		if _, err := vc.Read(make([]byte, 8)); !errors.Is(err, io.ErrNoProgress) {
			t.Fatalf("err = %v, want io.ErrNoProgress", err)
		}
	})

	t.Run("padding discard with non-empty buffer is zero-alloc", func(t *testing.T) {
		stream := append(bytes.Repeat([]byte{0xDD}, 200), contentFrame([]byte("OK"), 0)...)
		overlay := &streamOverlay{r: bytes.NewReader(stream)}
		vc := &Conn{overlayConn: overlay, userUUID: make([]byte, 16)}
		vc.reader.vision = vc
		buf := make([]byte, 64)
		allocs := testing.AllocsPerRun(100, func() {
			overlay.r.Reset(stream)
			vc.readLastCommand = commandPaddingContinue
			vc.readRemainingContent = 0
			vc.readRemainingPadding = 200
			n, err := vc.Read(buf)
			if err != nil && err != io.EOF {
				t.Fatalf("Read: %v", err)
			}
			if n != 2 || buf[0] != 'O' || buf[1] != 'K' {
				t.Fatalf("got %q, want %q", buf[:n], "OK")
			}
		})
		if allocs != 0 {
			t.Fatalf("allocs = %.1f, want 0", allocs)
		}
	})
}
