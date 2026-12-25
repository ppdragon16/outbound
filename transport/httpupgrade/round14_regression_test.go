package httpupgrade

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

type pipeParentDialer struct {
	netproxy.Dialer
	conn net.Conn
}

func (p pipeParentDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return p.conn, nil
}
func (p pipeParentDialer) Connect() error    { return nil }
func (p pipeParentDialer) Disconnect() error { return nil }
func (p pipeParentDialer) Alive() bool       { return true }

func TestHTTPUpgradeAcceptsReasonless101AndMultiTokenConnection(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		br := bufio.NewReader(c2)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		_, _ = io.WriteString(c2, "HTTP/1.1 101 \r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\n\r\nhello")
	}()

	d := &Dialer{
		StatelessDialer: protocol.StatelessDialer{ParentDialer: pipeParentDialer{conn: c1}},
		host:            "example.com",
		path:            "/ws",
	}
	conn, err := d.DialContext(context.Background(), "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("DialContext failed: %v", err)
	}
	defer conn.Close()

	buf := make([]byte, 5)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(buf) != "hello" {
		t.Fatalf("got %q, want hello", string(buf))
	}
}
