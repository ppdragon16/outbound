package mux

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestWriteDataChunksLargerThanUint16(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	s := newSession(c1, 0)
	defer s.Close()

	payload := bytes.Repeat([]byte("M"), 70000) // > 65535
	readErrCh := make(chan error, 1)
	var reassembled []byte
	go func() {
		defer func() { readErrCh <- nil }()
		for len(reassembled) < len(payload) {
			var hdr [8]byte
			if _, err := io.ReadFull(c2, hdr[:]); err != nil {
				readErrCh <- err
				return
			}
			if binary.BigEndian.Uint16(hdr[0:2]) != 4 || hdr[4] != SessionStatusKeep || hdr[5] != OptionData {
				readErrCh <- io.ErrUnexpectedEOF
				return
			}
			chunkLen := int(binary.BigEndian.Uint16(hdr[6:8]))
			buf := make([]byte, chunkLen)
			if _, err := io.ReadFull(c2, buf); err != nil {
				readErrCh <- err
				return
			}
			reassembled = append(reassembled, buf...)
		}
	}()

	n, err := s.writeData(1, payload)
	if err != nil {
		t.Fatalf("writeData: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("writeData returned %d, want %d", n, len(payload))
	}
	if err := <-readErrCh; err != nil {
		t.Fatalf("peer read frames: %v", err)
	}
	if !bytes.Equal(reassembled, payload) {
		t.Fatalf("reassembled %d bytes, want %d", len(reassembled), len(payload))
	}
}

func TestStreamReadDataDoesNotLeakQueuedBufferAfterClose(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	s := newSession(c1, 0)
	defer s.Close()
	st := newStream(s, 7)

	// Build a data frame of 32 bytes; block mid-read so Close() runs before readData appends.
	pr, pw := io.Pipe()
	go func() {
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], 32)
		_, _ = pw.Write(lenBuf[:])
		time.Sleep(15 * time.Millisecond)
		_, _ = pw.Write(make([]byte, 32))
		_ = pw.Close()
	}()

	done := make(chan error, 1)
	go func() {
		done <- st.readData(pr)
	}()

	time.Sleep(5 * time.Millisecond)
	st.terminate()

	if err := <-done; err != nil {
		t.Fatalf("readData after terminate: %v", err)
	}
	st.readMu.Lock()
	leaked := st.ringCount != 0 || st.queued != 0
	st.readMu.Unlock()
	if leaked {
		t.Fatal("readData appended a pooled buffer to a closed stream and leaked it")
	}
}

func TestStreamSetReadDeadlineNoLostWakeup(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	s := newSession(c1, 0)
	defer s.Close()
	st := newStream(s, 9)
	defer st.Close()

	for i := 0; i < 30; i++ {
		_ = st.SetReadDeadline(time.Time{})
		errCh := make(chan error, 1)
		go func() {
			_, err := st.Read(make([]byte, 16))
			errCh <- err
		}()
		if err := st.SetReadDeadline(time.Now().Add(2 * time.Millisecond)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		select {
		case err := <-errCh:
			if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				t.Fatalf("iter %d: Read err = %v, want timeout", i, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("iter %d: Read missed deadline wakeup and deadlocked", i)
		}
	}
}
