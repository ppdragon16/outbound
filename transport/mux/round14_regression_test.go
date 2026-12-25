package mux

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func TestMuxRejectsInvalidPortAndOversizedHostWithoutCancelingIdle(t *testing.T) {
	m := &Mux{}
	if _, err := m.DialContext(context.Background(), "tcp", "example.com:70000"); err == nil {
		t.Fatal("expected error for port > 65535")
	}
	if _, err := m.DialContext(context.Background(), "tcp", "example.com:-1"); err == nil {
		t.Fatal("expected error for negative port")
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	s := newSession(c1, 50*time.Millisecond)
	defer s.Close()
	s.onStreamsEmpty()

	longHost := strings.Repeat("a", 256)
	if _, err := s.openStream("tcp", longHost, 80); err == nil {
		t.Fatal("expected error for domain > 255 bytes")
	}
	// Idle timer must still fire since openStream rejected before cancelIdleTimer.
	deadline := time.Now().Add(500 * time.Millisecond)
	for !s.IsClosed() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !s.IsClosed() {
		t.Fatal("idle timer was canceled by invalid oversized-host openStream")
	}
}

func TestMuxReadLoopClosesOnUnknownOpcode(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	s := newSession(c1, 0)
	defer s.Close()

	var frame [6]byte
	binary.BigEndian.PutUint16(frame[0:2], 4)
	binary.BigEndian.PutUint16(frame[2:4], 1)
	frame[4] = 0x7f // unknown opcode
	frame[5] = OptionNone
	if _, err := c2.Write(frame[:]); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	for !s.IsClosed() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !s.IsClosed() {
		t.Fatal("session should close on unknown opcode")
	}
}
