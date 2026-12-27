package vless

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"

	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/vless/vision"
)

type fakeTLSParentDialer struct {
	protocol.StatelessDialer
}

func (f *fakeTLSParentDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	// Close peer asynchronously when c1 closes; Vision NewConn only inspects
	// the *tls.Conn type and does not perform I/O during DialContext.
	go func() {
		_, _ = io.Copy(io.Discard, c2)
		_ = c2.Close()
	}()
	return tls.Client(c1, &tls.Config{InsecureSkipVerify: true}), nil
}

func (f *fakeTLSParentDialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	return nil, io.ErrUnexpectedEOF
}

func TestVLESSVisionTCPPreservesWriterToAndUDPUsesPacketConn(t *testing.T) {
	d, err := NewDialer(&fakeTLSParentDialer{}, protocol.Header{
		ProxyAddress: "127.0.0.1:443",
		Password:     "11111111-1111-1111-1111-111111111111",
		Feature1:     XRV,
	})
	if err != nil {
		t.Fatal(err)
	}

	tcpConn, err := d.DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("DialContext tcp: %v", err)
	}
	defer tcpConn.Close()

	if _, isPacket := tcpConn.(*vision.PacketConn); isPacket {
		t.Fatalf("VLESS Vision TCP returned *vision.PacketConn, which shadows io.WriterTo/splice(2)")
	}
	if _, ok := tcpConn.(*vision.Conn); !ok {
		t.Fatalf("VLESS Vision TCP returned %T, want *vision.Conn", tcpConn)
	}
	if _, ok := tcpConn.(io.WriterTo); !ok {
		t.Fatalf("VLESS Vision TCP %T does not implement io.WriterTo", tcpConn)
	}

	udpConn, err := d.DialContext(context.Background(), "udp", "8.8.8.8:53")
	if err != nil {
		t.Fatalf("DialContext udp: %v", err)
	}
	defer udpConn.Close()

	if _, ok := udpConn.(*vision.PacketConn); !ok {
		t.Fatalf("VLESS Vision UDP returned %T, want *vision.PacketConn", udpConn)
	}
}

func TestVLESSCmdKeyInlinedAndIsolated(t *testing.T) {
	src := make([]byte, 16)
	for i := range src {
		src[i] = byte(0x10 + i)
	}
	want := append([]byte(nil), src...)
	c, err := newConnContextWithAddons(context.Background(), &partialFailConn{}, Metadata{}, src, nil)
	if err != nil {
		t.Fatalf("newConnContextWithAddons: %v", err)
	}
	defer c.Close()
	src[0] ^= 0xff
	if string(c.cmdKey) != string(want) {
		t.Fatalf("cmdKey = %x, want %x", c.cmdKey, want)
	}
	if len(c.cmdKey) == 0 || &c.cmdKey[0] != &c.cmdKeyBuf[0] {
		t.Fatalf("expected 16-byte cmdKey to be backed by inline cmdKeyBuf")
	}
}
