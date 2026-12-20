package server

import (
	"net"
	"reflect"
	"testing"

	quic "github.com/daeuniverse/quic-go"
)

// TestServerCreatesFreshCongestionControllerPerClient verifies that Server
// does not share a single InitialCongestionControl instance across incoming
// QUIC clients, and instead provisions a distinct sender per client via
// GetConfigForClient.
func TestServerCreatesFreshCongestionControllerPerClient(t *testing.T) {
	cases := []struct {
		name string
		conf Config
	}{
		{name: "default", conf: Config{}},
		{name: "bbr", conf: Config{CongestionControl: "bbr"}},
		{name: "brutal", conf: Config{CongestionControl: "brutal", Bandwidth: 100}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := New(tc.conf)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer srv.Close()

			qcfg := srv.h3.QUICConfig
			if qcfg == nil {
				t.Fatal("h3.QUICConfig must be set")
			}
			if qcfg.InitialCongestionControl != nil {
				t.Fatal("shared h3.QUICConfig must not hold a shared InitialCongestionControl")
			}
			if qcfg.GetConfigForClient == nil {
				t.Fatal("h3.QUICConfig.GetConfigForClient must be set")
			}

			c1, err := qcfg.GetConfigForClient(&quic.ClientHelloInfo{
				RemoteAddr: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 10001},
			})
			if err != nil {
				t.Fatalf("GetConfigForClient #1: %v", err)
			}
			c2, err := qcfg.GetConfigForClient(&quic.ClientHelloInfo{
				RemoteAddr: &net.UDPAddr{IP: net.ParseIP("::1"), Port: 10002},
			})
			if err != nil {
				t.Fatalf("GetConfigForClient #2: %v", err)
			}

			if c1 == c2 || c1 == qcfg || c2 == qcfg {
				t.Fatal("GetConfigForClient must return a distinct cloned quic.Config per client")
			}
			if !c1.EnableDatagrams || !c1.Allow0RTT || !c2.EnableDatagrams || !c2.Allow0RTT {
				t.Fatal("per-client quic.Config must preserve EnableDatagrams and Allow0RTT")
			}
			if c1.GetConfigForClient != nil || c2.GetConfigForClient != nil {
				t.Fatal("per-client quic.Config should not retain GetConfigForClient")
			}
			if c1.InitialCongestionControl == nil || c2.InitialCongestionControl == nil {
				t.Fatal("per-client InitialCongestionControl must be non-nil")
			}
			p1 := reflect.ValueOf(c1.InitialCongestionControl).Pointer()
			p2 := reflect.ValueOf(c2.InitialCongestionControl).Pointer()
			if p1 == p2 {
				t.Fatalf("GetConfigForClient reused InitialCongestionControl across clients: %x", p1)
			}
		})
	}
}
