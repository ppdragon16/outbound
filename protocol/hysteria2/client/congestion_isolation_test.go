package client

import (
	"net"
	"reflect"
	"testing"

	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/protocol/hysteria2/udphop"
)

// TestDialQUICConfigCreatesFreshSenderPerAttempt verifies that every dial
// attempt gets its own cloned quic.Config and a fresh InitialCongestionControl
// sender, so happy-eyeballs candidates, port-hopping retries, and reconnects
// never share one stateful sender.
func TestDialQUICConfigCreatesFreshSenderPerAttempt(t *testing.T) {
	v4 := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443}
	v6 := &net.UDPAddr{IP: net.ParseIP("::1"), Port: 443}
	hop := &udphop.UDPHopAddr{IP: net.ParseIP("127.0.0.1")}

	c, err := NewClient(&Config{
		Addrs:      []net.Addr{v4, v6},
		NextDialer: direct.Direct,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if c.config.QUICConfig.InitialCongestionControl != nil {
		t.Fatal("template QUICConfig must not hold a shared InitialCongestionControl")
	}

	cfg1 := c.dialQUICConfig(v4)
	cfg2 := c.dialQUICConfig(v6)
	cfg3 := c.dialQUICConfig(hop)

	if cfg1 == cfg2 || cfg1 == &c.config.QUICConfig || cfg2 == &c.config.QUICConfig {
		t.Fatal("dialQUICConfig must return a fresh quic.Config clone per attempt")
	}
	for i, cfg := range []*struct {
		name string
		cc   any
	}{
		{"v4", cfg1.InitialCongestionControl},
		{"v6", cfg2.InitialCongestionControl},
		{"hop", cfg3.InitialCongestionControl},
	} {
		if cfg.cc == nil {
			t.Fatalf("attempt %d (%s): InitialCongestionControl is nil", i, cfg.name)
		}
	}

	p1 := reflect.ValueOf(cfg1.InitialCongestionControl).Pointer()
	p2 := reflect.ValueOf(cfg2.InitialCongestionControl).Pointer()
	p3 := reflect.ValueOf(cfg3.InitialCongestionControl).Pointer()
	if p1 == p2 || p1 == p3 || p2 == p3 {
		t.Fatalf("dialQUICConfig reused InitialCongestionControl instance across attempts: %x %x %x", p1, p2, p3)
	}
}
