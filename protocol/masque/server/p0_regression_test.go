package server_test

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/protocol/masque/server"
)

// TestServerServeUDPExitsImmediatelyOnClientClose verifies that closing a
// client UDP flow releases the server's serveUDP handler, UDP socket, and
// stream slot promptly even when IdleTimeout is 5 minutes and the UDP target
// never replies. Previously, serveUDP only checked s.ctx.Done() (not the
// request/flow ctx.Done()), leaking every closed flow for 5 minutes until
// MaxIncomingStreams was exhausted.
func TestServerServeUDPExitsImmediatelyOnClientClose(t *testing.T) {
	srv, err := server.New(server.Config{
		Certificate:        cert(t),
		AllowTarget:        func(string, netip.AddrPort) error { return nil },
		IdleTimeout:        5 * time.Minute,
		MaxIncomingStreams: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(pc) }()
	t.Cleanup(func() { _ = srv.Close() })

	// Silent UDP target: accepts packets and never replies, so up.Read would
	// otherwise time out repeatedly for the entire 5-minute IdleTimeout.
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	silentAddr := silent.LocalAddr().(*net.UDPAddr)

	c := newClient(t, pc.LocalAddr().String())

	// Open and close 10 flows (> MaxIncomingStreams=4) against the silent target.
	// Each close must release its server-side stream slot promptly rather than
	// holding it for the 5-minute IdleTimeout.
	for i := 0; i < 10; i++ {
		p, err := c.ListenPacket(context.Background())
		if err != nil {
			t.Fatalf("flow %d ListenPacket: %v", i, err)
		}
		if err := p.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := p.WriteTo([]byte("one-way"), silentAddr); err != nil {
			t.Fatalf("flow %d WriteTo (server leaked closed UDP stream slots?): %v", i, err)
		}
		if err := p.Close(); err != nil {
			t.Fatalf("flow %d Close: %v", i, err)
		}
	}
}
