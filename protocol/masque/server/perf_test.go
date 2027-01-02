package server_test

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/pool"
	masque "github.com/daeuniverse/outbound/protocol/masque"
	quic "github.com/daeuniverse/quic-go"
	"github.com/daeuniverse/quic-go/http3"
	utls "github.com/refraction-networking/utls"
)

func startUDPEchoTarget(t *testing.T) *net.UDPAddr {
	t.Helper()
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], from)
		}
	}()
	return echo.LocalAddr().(*net.UDPAddr)
}

func TestServerServeUDPCapsuleFallbackEndToEnd(t *testing.T) {
	proxyAddr := startProxy(t, nil)
	target := startUDPEchoTarget(t)

	client, err := masque.NewClient(proxyAddr, "masque.test", true, masque.WithCapsuleFallback())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	pc, err := client.ListenPacket(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	// 4096B exceeds QUIC DATAGRAM MTU on both directions: client sends capsule
	// and server falls back to capsule on DatagramTooLargeError.
	payload := bytes.Repeat([]byte{0x3C}, 4096)
	if n, err := pc.WriteTo(payload, target); err != nil || n != len(payload) {
		t.Fatalf("WriteTo 4096B = (%d, %v), want (%d, nil)", n, err, len(payload))
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 8192)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom 4096B capsule echo: %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("capsule echo mismatch: got %d bytes, want %d bytes", n, len(payload))
	}
}

func TestServerServeUDPDatagramDisabledClient(t *testing.T) {
	proxyAddr := startProxy(t, nil)
	target := startUDPEchoTarget(t)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	qconn, err := quic.DialAddr(ctx, proxyAddr, &utls.Config{
		ServerName:         "masque.test",
		InsecureSkipVerify: true,
		NextProtos:         []string{http3.NextProtoH3},
	}, &quic.Config{
		EnableDatagrams: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer qconn.CloseWithError(0, "")

	tr := &http3.Transport{EnableDatagrams: false, DisableCompression: true}
	defer tr.Close()
	cc := tr.NewClientConn(qconn)

	str, err := cc.OpenRequestStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		str.CancelRead(0)
		_ = str.Close()
	}()

	req := &http.Request{
		Method: http.MethodConnect,
		Proto:  "connect-udp",
		Host:   proxyAddr,
		URL: &url.URL{
			Scheme: "https",
			Host:   proxyAddr,
			Path:   "/.well-known/masque/udp/127.0.0.1/" + strconv.Itoa(target.Port) + "/",
		},
		Header: http.Header{"Capsule-Protocol": []string{"?1"}},
	}
	if err := str.SendRequestHeader(req); err != nil {
		t.Fatal(err)
	}
	rsp, err := str.ReadResponse()
	if err != nil {
		t.Fatal(err)
	}
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status: %s", rsp.Status)
	}

	for _, msg := range []string{"no-dgram-1", "no-dgram-2"} {
		if err := masque.WriteDatagramCapsule(str, []byte(msg)); err != nil {
			t.Fatalf("WriteDatagramCapsule(%q): %v", msg, err)
		}
		rawBuf, got, err := masque.ReadDatagramCapsule(str)
		if err != nil {
			t.Fatalf("ReadDatagramCapsule(%q): %v", msg, err)
		}
		match := string(got) == msg
		pool.PutBuffer(rawBuf)
		if !match {
			t.Fatalf("capsule echo mismatch: want %q", msg)
		}
	}
}
