package masque

import (
	"net"
	"reflect"
	"testing"
)

// TestDialQuicConfigCreatesFreshSenderPerReconnect verifies that Client does
// not pin a single InitialCongestionControl instance on its template quicConf,
// and instead constructs a fresh sender on every reconnect.
func TestDialQuicConfigCreatesFreshSenderPerReconnect(t *testing.T) {
	addr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443}

	cases := []struct {
		name string
		opts []Option
	}{
		{name: "default"},
		{name: "bbr", opts: []Option{WithCongestionControl("bbr")}},
		{name: "brutal", opts: []Option{WithCongestionControl("brutal"), WithBandwidth(100)}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewClient("127.0.0.1:443", "127.0.0.1", true, tc.opts...)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			defer c.Close()

			if c.quicConf.InitialCongestionControl != nil {
				t.Fatal("template quicConf must not hold a shared InitialCongestionControl")
			}

			cfg1 := c.dialQuicConfig(addr)
			cfg2 := c.dialQuicConfig(addr)
			if cfg1 == c.quicConf || cfg2 == c.quicConf || cfg1 == cfg2 {
				t.Fatal("dialQuicConfig must return a distinct cloned quic.Config per connect")
			}
			if cfg1.InitialCongestionControl == nil || cfg2.InitialCongestionControl == nil {
				t.Fatal("InitialCongestionControl must be populated on each connect")
			}
			p1 := reflect.ValueOf(cfg1.InitialCongestionControl).Pointer()
			p2 := reflect.ValueOf(cfg2.InitialCongestionControl).Pointer()
			if p1 == p2 {
				t.Fatalf("dialQuicConfig reused InitialCongestionControl across reconnects: %x", p1)
			}
		})
	}
}
