package socks5

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/protocol/infra/socks"
)

func TestSocks5ConnectRejectsUnnegotiatedAuthAndRespectsContextCancel(t *testing.T) {
	t.Run("rejects unrequested AuthPassword when no credentials configured", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		go func() {
			var req [4]byte
			_, _ = c2.Read(req[:])
			// Malicious proxy replies with AuthPassword despite client offering only AuthNone.
			_, _ = c2.Write([]byte{Version, socks.AuthPassword})
		}()

		s := &Socks5{addr: "127.0.0.1:1080"}
		buf := make([]byte, socks.MaxAddrLen)
		_, err := s.connect(c1, "1.1.1.1:80", socks.CmdConnect, buf)
		if err == nil || !strings.Contains(err.Error(), "unrequested") {
			t.Fatalf("expected unrequested auth error, got %v", err)
		}
	})

	t.Run("rejects unknown auth method", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		go func() {
			var req [4]byte
			_, _ = c2.Read(req[:])
			_, _ = c2.Write([]byte{Version, 0x05})
		}()

		s := &Socks5{addr: "127.0.0.1:1080"}
		buf := make([]byte, socks.MaxAddrLen)
		_, err := s.connect(c1, "1.1.1.1:80", socks.CmdConnect, buf)
		if err == nil || !strings.Contains(err.Error(), "unsupported auth method") {
			t.Fatalf("expected unsupported auth method error, got %v", err)
		}
	})

	t.Run("context cancel unblocks stalled handshake", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c2.Close()
		s := &Socks5{
			addr:    "127.0.0.1:1080",
			network: "tcp",
		}
		s.ParentDialer = dialFunc(func(context.Context, string, string) (net.Conn, error) {
			return c1, nil
		})
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			// Consume greeting then stall forever.
			var tmp [4]byte
			_, _ = c2.Read(tmp[:])
			time.Sleep(25 * time.Millisecond)
			cancel()
		}()
		_, err := s.DialContext(ctx, "tcp", "1.1.1.1:80")
		if err != context.Canceled {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})
}

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func (f dialFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}
func (f dialFunc) ListenPacket(context.Context, string) (net.PacketConn, error) { return nil, nil }
func (f dialFunc) Connect() error                                             { return nil }
func (f dialFunc) Disconnect() error                                          { return nil }
func (f dialFunc) Alive() bool                                                { return true }
