package tuic

import (
	"net"
	"reflect"
	"testing"

	"github.com/daeuniverse/quic-go"
)

// TestDialQuicConfigCreatesFreshSenderPerAttempt verifies that every QUIC dial
// attempt gets its own cloned quic.Config and a fresh InitialCongestionControl
// sender, so concurrent happy-eyeballs legs and reconnects never share one
// stateful sender.
func TestDialQuicConfigCreatesFreshSenderPerAttempt(t *testing.T) {
	v4 := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443}
	v6 := &net.UDPAddr{IP: net.ParseIP("::1"), Port: 443}

	for _, ccName := range []string{"", "bbr", "bbrv3", "brutal"} {
		t.Run("cc="+ccName, func(t *testing.T) {
			tmpl := &quic.Config{EnableDatagrams: true}
			c := &clientImpl{
				ClientOption: &ClientOption{
					QuicConfig:           tmpl,
					CongestionController: ccName,
				},
			}
			cfg1 := c.dialQuicConfig(v4)
			cfg2 := c.dialQuicConfig(v6)

			if cfg1 == tmpl || cfg2 == tmpl || cfg1 == cfg2 {
				t.Fatal("dialQuicConfig must return a distinct cloned quic.Config per call")
			}
			if tmpl.InitialCongestionControl != nil {
				t.Fatal("template QuicConfig must not be mutated")
			}
			if cfg1.InitialCongestionControl == nil || cfg2.InitialCongestionControl == nil {
				t.Fatal("InitialCongestionControl must be populated on each dial config")
			}
			p1 := reflect.ValueOf(cfg1.InitialCongestionControl).Pointer()
			p2 := reflect.ValueOf(cfg2.InitialCongestionControl).Pointer()
			if p1 == p2 {
				t.Fatalf("dialQuicConfig reused InitialCongestionControl instance: %x", p1)
			}
		})
	}
}
