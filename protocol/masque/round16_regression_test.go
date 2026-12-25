package masque

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
)

func TestPacketConnRejectsInvalidAddrPort(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pc := &packetConn{ctx: ctx, cancel: cancel}

	var dropped *netproxy.ErrDatagramDropped
	if _, err := pc.WriteToAddrPort([]byte("hi"), netip.AddrPort{}); !errors.As(err, &dropped) {
		t.Fatalf("WriteToAddrPort(invalid) err = %v, want *netproxy.ErrDatagramDropped", err)
	}
}
