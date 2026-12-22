package simpleobfs

import (
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func TestTLSObfsReadTimeoutPreservesHeaderAndBodyProgress(t *testing.T) {
	// First response: 105B prefix + 2B length (5) + "hello"
	firstHdr := make([]byte, 107)
	binary.BigEndian.PutUint16(firstHdr[105:107], 5)
	sc := &r11ScriptedConn{
		steps: []stepRead{
			{data: firstHdr[:40], err: r11TimeoutErr{}},
			{data: firstHdr[40:], err: nil},
			{data: []byte("he"), err: r11TimeoutErr{}},
			{data: []byte("llo"), err: nil},
		},
	}
	to := NewTLSObfs(sc, "example.com")
	buf := make([]byte, 16)

	// 1. Partial first-response header timeout must keep firstResponse & hdrOff.
	if _, err := to.Read(buf); err == nil {
		t.Fatal("expected timeout on partial first-response header")
	}
	// 2. Rest of header + partial body timeout delivers "he" and saves remain=3.
	n, err := to.Read(buf)
	if err == nil || string(buf[:n]) != "he" {
		t.Fatalf("partial body read = (%q, %v), want (\"he\", timeout)", buf[:n], err)
	}
	// 3. Retry resumes remaining 3 bytes without losing framing.
	n, err = to.Read(buf)
	if err != nil || string(buf[:n]) != "llo" {
		t.Fatalf("resumed body read = (%q, %v), want (\"llo\", nil)", buf[:n], err)
	}
}

func TestTLSObfsReadEOFAfterTimeoutReturnsUnexpectedEOF(t *testing.T) {
	// 1. Timeout mid-header followed by EOF must return io.ErrUnexpectedEOF.
	hdr := make([]byte, 5)
	binary.BigEndian.PutUint16(hdr[3:5], 5)
	scMidHdr := &r11ScriptedConn{
		steps: []stepRead{
			{data: hdr[:2], err: r11TimeoutErr{}},
			{data: nil, err: io.EOF},
		},
	}
	to1 := NewTLSObfs(scMidHdr, "example.com").(*TLSObfs)
	to1.firstResponse = false
	buf := make([]byte, 16)
	if _, err := to1.Read(buf); err == nil {
		t.Fatal("expected timeout on partial header")
	}
	if _, err := to1.Read(buf); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("EOF after partial header = %v, want io.ErrUnexpectedEOF", err)
	}

	// 2. Timeout mid-body followed by EOF must return io.ErrUnexpectedEOF.
	scMidBody := &r11ScriptedConn{
		steps: []stepRead{
			{data: hdr, err: nil},
			{data: []byte("he"), err: r11TimeoutErr{}},
			{data: nil, err: io.EOF},
		},
	}
	to2 := NewTLSObfs(scMidBody, "example.com").(*TLSObfs)
	to2.firstResponse = false
	if n, err := to2.Read(buf); err == nil || string(buf[:n]) != "he" {
		t.Fatalf("partial body = (%q, %v), want (\"he\", timeout)", buf[:n], err)
	}
	if _, err := to2.Read(buf); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("EOF after partial body = %v, want io.ErrUnexpectedEOF", err)
	}

	// 3. Clean EOF at a record boundary must stay io.EOF.
	scClean := &r11ScriptedConn{
		steps: []stepRead{
			{data: nil, err: io.EOF},
		},
	}
	to3 := NewTLSObfs(scClean, "example.com").(*TLSObfs)
	to3.firstResponse = false
	if _, err := to3.Read(buf); !errors.Is(err, io.EOF) {
		t.Fatalf("clean boundary EOF = %v, want io.EOF", err)
	}
}
