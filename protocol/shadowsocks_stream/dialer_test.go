package shadowsocks_stream

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/direct"
)

type Params struct {
	Method, Passwd, Address, Port string
}

func requireLiveServer(t *testing.T) {
	if os.Getenv("OUTBOUND_LIVE_SERVER_TESTS") == "" {
		t.Skip("integration test against a live proxy server; set the env var to run")
	}
}

// https://github.com/winterssy/SSR-Docker
func TestNewSSStream(t *testing.T) {
	requireLiveServer(t)

	params := Params{
		Method:  "aes-256-cfb",
		Passwd:  "p@ssw0rd",
		Address: "localhost",
		Port:    "8989",
	}
	dialer, err := NewDialer(direct.NewDirectDialer(direct.Option{}), protocol.Header{
		Cipher:       params.Method,
		Password:     params.Passwd,
		ProxyAddress: net.JoinHostPort(params.Address, params.Port),
	})
	if err != nil {
		t.Fatal(err)
	}
	c := http.Client{
		Transport: &http.Transport{Dial: func(network string, addr string) (net.Conn, error) {
			return dialer.DialContext(context.Background(), "tcp", addr)
		}},
	}
	resp, err := c.Get("https://www.baidu.com")
	if err != nil {
		t.Fatal(err)
	}
	buf := new(bytes.Buffer)
	buf.ReadFrom(resp.Body)
	defer resp.Body.Close()
	t.Log(buf.String())
}

type recordingSSPacketConn struct {
	packets [][]byte
}

func (c *recordingSSPacketConn) Read([]byte) (int, error)  { return 0, nil }
func (c *recordingSSPacketConn) Write([]byte) (int, error) { return 0, nil }
func (c *recordingSSPacketConn) ReadFrom([]byte) (int, netip.AddrPort, error) {
	return 0, netip.AddrPort{}, nil
}
func (c *recordingSSPacketConn) WriteTo(p []byte, _ string) (int, error) {
	cp := append([]byte(nil), p...)
	c.packets = append(c.packets, cp)
	return len(p), nil
}
func (c *recordingSSPacketConn) Close() error                       { return nil }
func (c *recordingSSPacketConn) SetDeadline(time.Time) error        { return nil }
func (c *recordingSSPacketConn) SetReadDeadline(time.Time) error    { return nil }
func (c *recordingSSPacketConn) SetWriteDeadline(time.Time) error   { return nil }

func TestNetPacketConnWriteToUDPAddrFastPath(t *testing.T) {
	sc, err := ciphers.NewStreamCipher("aes-256-cfb", "pw")
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordingSSPacketConn{}
	pc := &netPacketConn{UdpConn: NewUdpConn(rec, sc, nil, "127.0.0.1:8388")}
	addr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 53}
	if n, err := pc.WriteTo([]byte("hello"), addr); err != nil || n != 5 {
		t.Fatalf("WriteTo = (%d, %v), want (5, nil)", n, err)
	}
	if len(rec.packets) != 1 || len(rec.packets[0]) != sc.InfoIVLen()+7+5 {
		t.Fatalf("unexpected wire packet count/len: %d", len(rec.packets))
	}
}
