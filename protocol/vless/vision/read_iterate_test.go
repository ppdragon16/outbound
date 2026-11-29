// SPDX-License-Identifier: AGPL-3.0-only

package vision

import (
	"bytes"
	"encoding/binary"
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
	vc.reader = &readWrapper{vision: vc}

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
	vc.reader = &readWrapper{vision: vc}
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
