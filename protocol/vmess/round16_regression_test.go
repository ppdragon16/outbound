package vmess

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

func TestVMessPacketAddrRejectsInvalidAddrPort(t *testing.T) {
	c := &Conn{
		metadata: Metadata{
			Metadata: protocol.Metadata{
				Type:     protocol.MetadataTypeDomain,
				Hostname: SeqPacketMagicAddress,
			},
			Network: "udp",
		},
	}
	var dropped *netproxy.ErrDatagramDropped
	if _, err := c.WriteToAddrPort([]byte("hi"), netip.AddrPort{}); !errors.As(err, &dropped) {
		t.Fatalf("WriteToAddrPort(invalid) err = %v, want *netproxy.ErrDatagramDropped", err)
	}
}
