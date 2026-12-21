package direct

import (
	"context"
	"net"
	"testing"
)

func TestDirectTFOAllowsUDPDial(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	d := NewDirectDialer(Option{TFO: true})
	conn, err := d.DialContext(context.Background(), "udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("DialContext udp with TFO=true failed: %v", err)
	}
	_ = conn.Close()
}
