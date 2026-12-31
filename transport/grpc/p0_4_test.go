package grpc

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/internal/realitytest"
	"github.com/daeuniverse/outbound/netproxy"
	proto "github.com/daeuniverse/outbound/pkg/gun_proto"
	"github.com/daeuniverse/outbound/protocol"
	transportTls "github.com/daeuniverse/outbound/transport/tls"
	ggrpc "google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

type captureTCPDialer struct {
	firstWrite atomic.Int64
	writes     atomic.Int32
}

type captureTCPConn struct {
	net.Conn
	d *captureTCPDialer
}

func (c *captureTCPConn) Write(p []byte) (int, error) {
	c.d.writes.Add(1)
	c.d.firstWrite.CompareAndSwap(0, int64(len(p)))
	return c.Conn.Write(p)
}

func (d *captureTCPDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var nd net.Dialer
	c, err := nd.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return &captureTCPConn{Conn: c, d: d}, nil
}
func (d *captureTCPDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, netproxy.UnsupportedTunnelTypeError
}
func (d *captureTCPDialer) Connect() error    { return nil }
func (d *captureTCPDialer) Disconnect() error { return nil }
func (d *captureTCPDialer) Alive() bool       { return true }

type authorityCheckGunServer struct {
	proto.UnimplementedGunServiceServer
	sawAuthority atomic.Value
}

func (s *authorityCheckGunServer) Tun(stream ggrpc.BidiStreamingServer[proto.Hunk, proto.Hunk]) error {
	if md, ok := metadata.FromIncomingContext(stream.Context()); ok {
		if auth := md.Get(":authority"); len(auth) > 0 {
			s.sawAuthority.Store(auth[0])
		}
	}
	for {
		h, err := stream.Recv()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		if err := stream.Send(&proto.Hunk{Data: h.Data}); err != nil {
			return err
		}
	}
}

func TestGrpcUTLSFragmentAndECHRetry(t *testing.T) {
	const (
		outerSNI = "outer-grpc-utls.example"
		innerSNI = "inner-grpc-utls.internal"
	)
	_, staleList := makeGRPCECH(t, 1, outerSNI)
	activeKey, _ := makeGRPCECH(t, 2, outerSNI)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvTLS := &tls.Config{
		MinVersion:               tls.VersionTLS13,
		NextProtos:               []string{"h2"},
		Certificates:             []tls.Certificate{makeGRPCCert(t, innerSNI, outerSNI)},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{activeKey},
	}
	var echAccepted atomic.Int32
	srv := ggrpc.NewServer(ggrpc.Creds(credentials.NewTLS(srvTLS)))
	proto.RegisterGunServiceServer(srv, &echoGunServer{innerSNI: innerSNI, echAccepted: &echAccepted})
	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()

	capDialer := &captureTCPDialer{}
	d := &Dialer{
		StatelessDialer: protocol.StatelessDialer{ParentDialer: capDialer},
		ServiceName:     "GunService",
		ServerName:      innerSNI,
		AllowInsecure:   true,
		ECH: ech.Options{
			Enabled: true,
			Config:  base64.StdEncoding.EncodeToString(staleList),
		},
		TLSOption: &dialer.ExtraOption{
			TlsImplementation:   "utls",
			UtlsImitate:         "chrome_133",
			TlsFragment:         true,
			TlsFragmentLength:   "10-20",
			TlsFragmentInterval: "1-2",
		},
	}
	defer d.Disconnect()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("gRPC uTLS+fragment+ECH DialContext failed: %v", err)
	}
	defer conn.Close()

	if first := capDialer.firstWrite.Load(); first == 0 || first > 25 {
		t.Fatalf("expected fragmented ClientHello first write <= 25 bytes, got %d", first)
	}
	payload := []byte("grpc-utls-fragment-ech-ok")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q, want %q", got, payload)
	}
	if echAccepted.Load() != 1 {
		t.Fatalf("expected ECHAccepted=1, got %d", echAccepted.Load())
	}
}

func TestGrpcCCKeyIsolatesTLSOptions(t *testing.T) {
	parent := &stubParentDialer{id: "p"}
	kBase, _ := grpcCCKeyFull(parent, "1.2.3.4:443", "sni.test", false, "ua", ech.Options{}, false, dialer.ExtraOption{}, false)
	kEmptyImpl, _ := grpcCCKeyFull(parent, "1.2.3.4:443", "sni.test", false, "ua", ech.Options{}, false, dialer.ExtraOption{
		TlsImplementation: "", UtlsImitate: "ignored", TlsFragmentLength: "ignored",
	}, true)
	kStdTLS, _ := grpcCCKeyFull(parent, "1.2.3.4:443", "sni.test", false, "ua", ech.Options{}, false, dialer.ExtraOption{
		TlsImplementation: "tls",
	}, true)
	if kBase != kEmptyImpl || kBase != kStdTLS {
		t.Fatalf("expected nil/empty/tls with unused fields to share cache key:\nbase=%+v\nempty=%+v\ntls=%+v", kBase, kEmptyImpl, kStdTLS)
	}
	kInsecure, _ := grpcCCKeyFull(parent, "1.2.3.4:443", "sni.test", false, "ua", ech.Options{}, false, dialer.ExtraOption{
		AllowInsecure: true,
	}, true)
	if kBase == kInsecure {
		t.Fatal("expected distinct cache key when tlsOpt.AllowInsecure=true")
	}
	kECH1, _ := grpcCCKeyFull(parent, "1.2.3.4:443", "sni.test", false, "ua", ech.Options{Enabled: true}, false, dialer.ExtraOption{
		ECHDNS: "https://1.1.1.1/dns-query",
	}, true)
	kECH2, _ := grpcCCKeyFull(parent, "1.2.3.4:443", "sni.test", false, "ua", ech.Options{Enabled: true}, false, dialer.ExtraOption{
		ECHDNS: "https://8.8.8.8/dns-query",
	}, true)
	if kECH1 == kECH2 {
		t.Fatal("expected distinct cache keys for distinct tlsOpt.ECHDNS")
	}
	kHandled, _ := grpcCCKeyFull(parent, "1.2.3.4:443", "sni.test", false, "ua", ech.Options{}, true, dialer.ExtraOption{}, false)
	kUTLS, _ := grpcCCKeyFull(parent, "1.2.3.4:443", "sni.test", false, "ua", ech.Options{}, false, dialer.ExtraOption{
		TlsImplementation: "utls", UtlsImitate: "chrome_133",
	}, true)
	kFrag, _ := grpcCCKeyFull(parent, "1.2.3.4:443", "sni.test", false, "ua", ech.Options{}, false, dialer.ExtraOption{
		TlsImplementation: "utls", UtlsImitate: "chrome_133", TlsFragment: true, TlsFragmentLength: "10-20", TlsFragmentInterval: "1-2",
	}, true)
	if kBase == kHandled || kBase == kUTLS || kUTLS == kFrag {
		t.Fatalf("expected distinct cache keys for TLS options:\nbase=%+v\nhandled=%+v\nutls=%+v\nfrag=%+v", kBase, kHandled, kUTLS, kFrag)
	}
}

func TestGrpcOverRealityVerifiesAuthority(t *testing.T) {
	priv, pbk := realitytest.GenerateKeyPair(t)
	sidBytes, _ := hex.DecodeString("deadbeef")
	var sid [8]byte
	copy(sid[:], sidBytes)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	authSrv := &authorityCheckGunServer{}
	srv := ggrpc.NewServer(ggrpc.Creds(insecure.NewCredentials()))
	proto.RegisterGunServiceServer(srv, authSrv)
	go func() {
		_ = srv.Serve(&realitytest.Listener{Listener: ln, Priv: priv, ShortID: sid, ALPN: []string{"h2"}})
	}()
	defer srv.Stop()

	realityDialer, err := transportTls.NewRealityWithOption(
		"reality://"+ln.Addr().String()+"?sni=reality.internal&fp=chrome_133&sid=deadbeef&pbk="+pbk+"&alpn=h2",
		grpcTestDirectDialer{},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	d := &Dialer{
		StatelessDialer: protocol.StatelessDialer{ParentDialer: realityDialer},
		ServiceName:     "GunService",
		ServerName:      "reality.internal",
		TLSHandled:      true,
	}
	defer d.Disconnect()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("gRPC over REALITY failed: %v", err)
	}
	defer conn.Close()

	payload := []byte("grpc-over-reality-ok")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q, want %q", got, payload)
	}
	if auth, _ := authSrv.sawAuthority.Load().(string); auth != "reality.internal" {
		t.Fatalf(":authority = %q, want reality.internal", auth)
	}
}
