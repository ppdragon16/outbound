package anytls

import (
	"encoding/binary"
	"io"
	"math"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/common"
)

func TestSessionConcurrentNewStreamSettingsFirstAndUniqueSID(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	s := newSession(clientConn, 1)
	s.sendPadding = false
	defer s.Close()

	const workers = 16
	type parsedFrame struct {
		cmd byte
		sid uint32
	}
	framesCh := make(chan []parsedFrame, 1)
	go func() {
		defer close(framesCh)
		var got []parsedFrame
		// Expect 1 cmdSettings + workers*(cmdSYN + cmdPSH) frames.
		want := 1 + workers*2
		var hdr rawHeader
		for len(got) < want {
			if _, err := io.ReadFull(serverConn, hdr[:]); err != nil {
				break
			}
			l := int(hdr.Length())
			if l > 0 {
				buf := make([]byte, l)
				if _, err := io.ReadFull(serverConn, buf); err != nil {
					break
				}
			}
			got = append(got, parsedFrame{cmd: hdr.Cmd(), sid: hdr.StreamID()})
		}
		framesCh <- got
	}()

	start := make(chan struct{})
	var wg sync.WaitGroup
	streams := make([]*stream, workers)
	errs := make([]error, workers)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			streams[idx], errs[idx] = s.newStream("1.1.1.1:80")
		}(i)
	}
	close(start)
	wg.Wait()

	seenSID := make(map[uint32]bool, workers)
	for i, err := range errs {
		if err != nil {
			t.Fatalf("worker %d newStream failed: %v", i, err)
		}
		if seenSID[streams[i].id] {
			t.Fatalf("duplicate stream ID %d", streams[i].id)
		}
		seenSID[streams[i].id] = true
	}

	frames := <-framesCh
	if len(frames) == 0 {
		t.Fatal("server received no frames")
	}
	if frames[0].cmd != cmdSettings {
		t.Fatalf("first wire frame must be cmdSettings (%d), got cmd=%d sid=%d", cmdSettings, frames[0].cmd, frames[0].sid)
	}
	settingsCount := 0
	synCount := 0
	for _, f := range frames {
		switch f.cmd {
		case cmdSettings:
			settingsCount++
		case cmdSYN:
			synCount++
		}
	}
	if settingsCount != 1 {
		t.Fatalf("expected exactly 1 cmdSettings frame, got %d", settingsCount)
	}
	if synCount != workers {
		t.Fatalf("expected %d cmdSYN frames, got %d", workers, synCount)
	}
}

func TestStreamWriteDeadlineClamping(t *testing.T) {
	if got := common.DeadlineUnixNano(time.Time{}); got != 0 {
		t.Fatalf("zero time = %d, want 0", got)
	}
	if got := common.DeadlineUnixNano(time.Unix(-100, 0)); got != 1 {
		t.Fatalf("pre-epoch time = %d, want 1", got)
	}
	if got := common.DeadlineUnixNano(time.Date(3000, 1, 1, 0, 0, 0, 0, time.UTC)); got != math.MaxInt64 {
		t.Fatalf("far-future time = %d, want MaxInt64", got)
	}
}

func TestSessionConnRefusedSubsequentReadEOF(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	s := newSession(clientConn, 1)
	s.sendPadding = false
	defer s.Close()

	go func() {
		var hdr rawHeader
		// Drain settings + SYN + PSH.
		for range 3 {
			if _, err := io.ReadFull(serverConn, hdr[:]); err != nil {
				return
			}
			if l := int(hdr.Length()); l > 0 {
				_, _ = io.CopyN(io.Discard, serverConn, int64(l))
			}
		}
		msg := []byte("refused")
		frame := make([]byte, headerOverHeadSize+len(msg))
		frame[0] = cmdSYNACK
		binary.BigEndian.PutUint32(frame[1:5], 1)
		binary.BigEndian.PutUint16(frame[5:7], uint16(len(msg)))
		copy(frame[headerOverHeadSize:], msg)
		_, _ = serverConn.Write(frame)
	}()

	dc, err := s.newDirectConn("1.1.1.1:80")
	if err != nil {
		t.Fatalf("newDirectConn: %v", err)
	}
	buf := make([]byte, 16)
	if n, err := dc.Read(buf); n != 0 || err != io.EOF {
		t.Fatalf("first Read = (%d, %v), want (0, io.EOF)", n, err)
	}
	if n, err := dc.Read(buf); n != 0 || err != io.EOF {
		t.Fatalf("second Read = (%d, %v), want (0, io.EOF)", n, err)
	}
	if dc.readHadError.Load() {
		t.Fatal("refused stream must not set readHadError")
	}
}
