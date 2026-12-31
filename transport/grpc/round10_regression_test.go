package grpc

import (
	"context"
	"net"
	"testing"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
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
	k1, ok1 := grpcCCKey(d1, "1.2.3.4:443", "example.com", false, "ua", ech.Options{})
	k2, ok2 := grpcCCKey(d2, "1.2.3.4:443", "example.com", false, "ua", ech.Options{})
	if !ok1 || !ok2 {
		t.Fatalf("expected comparable keys for pointer dialers: ok1=%v ok2=%v", ok1, ok2)
	}
	if k1 == k2 {
		t.Fatalf("expected distinct cache keys for distinct ParentDialers: %+v vs %+v", k1, k2)
	}
	k1Again, ok1Again := grpcCCKey(d1, "1.2.3.4:443", "example.com", false, "ua", ech.Options{})
	if !ok1Again || k1 != k1Again {
		t.Fatal("same ParentDialer must produce identical cache key")
	}
	k1ECH, ok1ECH := grpcCCKey(d1, "1.2.3.4:443", "example.com", false, "ua", ech.Options{Enabled: true})
	if !ok1ECH || k1 == k1ECH {
		t.Fatal("distinct ECH options must produce distinct cache keys")
	}

	// Non-comparable dialers (including interface-bearing structs whose dynamic
	// value is non-comparable) must report ok == false rather than panicking on
	// map lookup or colliding via %p.
	if _, ok := grpcCCKey(nonComparableValDialer{fn: func() {}}, "1.2.3.4:443", "example.com", false, "ua", ech.Options{}); ok {
		t.Fatal("expected nonComparableValDialer to be marked non-cacheable")
	}
	if _, ok := grpcCCKey(interfaceWrapDialer{Dialer: nonComparableValDialer{fn: func() {}}}, "1.2.3.4:443", "example.com", false, "ua", ech.Options{}); ok {
		t.Fatal("expected interfaceWrapDialer holding non-comparable value to be marked non-cacheable")
	}
}

type errParentDialer struct{ netproxy.Dialer }

func (errParentDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, net.ErrClosed
}

type uncompErrDialer struct{ fn func() }

func (uncompErrDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (uncompErrDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, net.ErrClosed
}
func (uncompErrDialer) Connect() error    { return nil }
func (uncompErrDialer) Disconnect() error { return nil }
func (uncompErrDialer) Alive() bool       { return true }

func TestGrpcDialerReusesWithUncomparableParentWithoutPanic(t *testing.T) {
	d := &Dialer{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: &errParentDialer{},
		},
		ServerName: "example.com",
	}
	defer func() { _ = d.Disconnect() }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// Prime the dialer with a comparable ParentDialer, then swap to an
	// uncomparable one; DialContext must re-check comparability instead of
	// panicking on globalCCMap lookup.
	_, _ = d.DialContext(ctx, "tcp", "127.0.0.1:443")
	d.ParentDialer = uncompErrDialer{fn: func() {}}
	_, _ = d.DialContext(ctx, "tcp", "127.0.0.1:443")
}

func TestGrpcTLSPassthroughCredsReportsHTTPS(t *testing.T) {
	creds := tlsPassthroughCreds{serverName: "example.com"}
	if info := creds.Info(); info.SecurityProtocol != "tls" || info.ServerName != "example.com" {
		t.Fatalf("unexpected ProtocolInfo: %+v", info)
	}
	if err := creds.ValidateAuthority("override.example.com"); err != nil {
		t.Fatalf("ValidateAuthority: %v", err)
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	gotConn, ai, err := creds.ClientHandshake(context.Background(), "example.com:443", c1)
	if err != nil || gotConn != c1 || ai.AuthType() != "tls" {
		t.Fatalf("ClientHandshake: conn=%v ai=%v err=%v", gotConn, ai, err)
	}
}
