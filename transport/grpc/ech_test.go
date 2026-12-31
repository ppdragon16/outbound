package grpc

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/common/ech"
	proto "github.com/daeuniverse/outbound/pkg/gun_proto"
	"github.com/daeuniverse/outbound/protocol"
	ggrpc "google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

type grpcTestDirectDialer struct{}

func (grpcTestDirectDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}
func (grpcTestDirectDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}
func (grpcTestDirectDialer) Connect() error    { return nil }
func (grpcTestDirectDialer) Disconnect() error { return nil }
func (grpcTestDirectDialer) Alive() bool       { return true }

type echoGunServer struct {
	proto.UnimplementedGunServiceServer
	innerSNI    string
	echAccepted *atomic.Int32
}

func (s *echoGunServer) Tun(stream ggrpc.BidiStreamingServer[proto.Hunk, proto.Hunk]) error {
	if p, ok := peer.FromContext(stream.Context()); ok {
		if ti, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			if ti.State.ECHAccepted && ti.State.ServerName == s.innerSNI {
				s.echAccepted.Add(1)
			}
		}
	}
	for {
		h, err := stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if err := stream.Send(&proto.Hunk{Data: h.Data}); err != nil {
			return err
		}
	}
}

func makeGRPCECH(t *testing.T, configID byte, publicName string) (tls.EncryptedClientHelloKey, []byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.PublicKey().Bytes()
	var body []byte
	body = append(body, configID)
	body = binary.BigEndian.AppendUint16(body, 0x0020)
	body = binary.BigEndian.AppendUint16(body, uint16(len(pub)))
	body = append(body, pub...)
	body = binary.BigEndian.AppendUint16(body, 4)
	body = binary.BigEndian.AppendUint16(body, 0x0001)
	body = binary.BigEndian.AppendUint16(body, 0x0001)
	body = append(body, 64)
	body = append(body, byte(len(publicName)))
	body = append(body, publicName...)
	body = binary.BigEndian.AppendUint16(body, 0)

	var cfg []byte
	cfg = binary.BigEndian.AppendUint16(cfg, 0xfe0d)
	cfg = binary.BigEndian.AppendUint16(cfg, uint16(len(body)))
	cfg = append(cfg, body...)

	var list []byte
	list = binary.BigEndian.AppendUint16(list, uint16(len(cfg)))
	list = append(list, cfg...)

	return tls.EncryptedClientHelloKey{
		Config:      cfg,
		PrivateKey:  k.Bytes(),
		SendAsRetry: true,
	}, list
}

func makeGRPCCert(t *testing.T, dnsNames ...string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func TestGRPCECHAndRejectionRetry(t *testing.T) {
	const (
		outerSNI = "outer-grpc.example"
		innerSNI = "inner-grpc.internal"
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

	d := &Dialer{
		StatelessDialer: protocol.StatelessDialer{ParentDialer: grpcTestDirectDialer{}},
		ServiceName:     "GunService",
		ServerName:      innerSNI,
		AllowInsecure:   true,
		ECH: ech.Options{
			Enabled: true,
			Config:  base64.StdEncoding.EncodeToString(staleList),
		},
	}
	defer d.Disconnect()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("gRPC DialContext with ECH retry failed: %v", err)
	}
	defer conn.Close()

	payload := []byte("grpc-ech-retry-ok")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q, want %q", got, payload)
	}
	if echAccepted.Load() != 1 {
		t.Fatalf("expected server ECHAccepted=1, got %d", echAccepted.Load())
	}
}
