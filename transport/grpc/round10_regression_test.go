package grpc

import (
	"context"
	"net"
	"testing"
)

type stubParentDialer struct{ id string }

func (s *stubParentDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, nil
}
func (s *stubParentDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, nil
}
func (s *stubParentDialer) Connect() error    { return nil }
func (s *stubParentDialer) Disconnect() error { return nil }
func (s *stubParentDialer) Alive() bool       { return true }

func TestGrpcCCKeyIsolatesParentDialers(t *testing.T) {
	d1 := &stubParentDialer{id: "a"}
	d2 := &stubParentDialer{id: "b"}
	k1 := grpcCCKey(d1, "1.2.3.4:443", "example.com", false, "ua")
	k2 := grpcCCKey(d2, "1.2.3.4:443", "example.com", false, "ua")
	if k1 == k2 {
		t.Fatalf("expected distinct cache keys for distinct ParentDialers: %+v vs %+v", k1, k2)
	}
	if k1 != grpcCCKey(d1, "1.2.3.4:443", "example.com", false, "ua") {
		t.Fatal("same ParentDialer must produce identical cache key")
	}
}
