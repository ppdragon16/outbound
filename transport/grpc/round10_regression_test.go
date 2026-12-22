package grpc

import (
	"context"
	"net"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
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

type nonComparableValDialer struct{ fn func() }

func (d nonComparableValDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, nil
}
func (d nonComparableValDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, nil
}
func (d nonComparableValDialer) Connect() error    { return nil }
func (d nonComparableValDialer) Disconnect() error { return nil }
func (d nonComparableValDialer) Alive() bool       { return true }

type interfaceWrapDialer struct{ netproxy.Dialer }

func TestGrpcCCKeyIsolatesParentDialers(t *testing.T) {
	d1 := &stubParentDialer{id: "a"}
	d2 := &stubParentDialer{id: "b"}
	k1, ok1 := grpcCCKey(d1, "1.2.3.4:443", "example.com", false, "ua")
	k2, ok2 := grpcCCKey(d2, "1.2.3.4:443", "example.com", false, "ua")
	if !ok1 || !ok2 {
		t.Fatalf("expected comparable keys for pointer dialers: ok1=%v ok2=%v", ok1, ok2)
	}
	if k1 == k2 {
		t.Fatalf("expected distinct cache keys for distinct ParentDialers: %+v vs %+v", k1, k2)
	}
	k1Again, ok1Again := grpcCCKey(d1, "1.2.3.4:443", "example.com", false, "ua")
	if !ok1Again || k1 != k1Again {
		t.Fatal("same ParentDialer must produce identical cache key")
	}

	// Non-comparable dialers (including interface-bearing structs whose dynamic
	// value is non-comparable) must report ok == false rather than panicking on
	// map lookup or colliding via %p.
	if _, ok := grpcCCKey(nonComparableValDialer{fn: func() {}}, "1.2.3.4:443", "example.com", false, "ua"); ok {
		t.Fatal("expected nonComparableValDialer to be marked non-cacheable")
	}
	if _, ok := grpcCCKey(interfaceWrapDialer{Dialer: nonComparableValDialer{fn: func() {}}}, "1.2.3.4:443", "example.com", false, "ua"); ok {
		t.Fatal("expected interfaceWrapDialer holding non-comparable value to be marked non-cacheable")
	}
}
