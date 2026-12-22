package simpleobfs

import (
	"encoding/binary"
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
