package netproxy

import "testing"

func TestNewAddrPreservesNetworkForDomainAddresses(t *testing.T) {
	tcpAddr := NewAddr("tcp", "example.com:443")
	if tcpAddr.Network() != "tcp" || tcpAddr.String() != "example.com:443" {
		t.Fatalf("NewAddr(tcp, domain) = (%q, %q), want (tcp, example.com:443)", tcpAddr.Network(), tcpAddr.String())
	}
	udpAddr := NewAddr("udp", "dns.google:53")
	if udpAddr.Network() != "udp" || udpAddr.String() != "dns.google:53" {
		t.Fatalf("NewAddr(udp, domain) = (%q, %q), want (udp, dns.google:53)", udpAddr.Network(), udpAddr.String())
	}
}

func TestNewAddrIPNetworksNoPanic(t *testing.T) {
	for _, netw := range []string{"tcp", "tcp4", "tcp6"} {
		a := NewAddr(netw, "127.0.0.1:443")
		if a.Network() != "tcp" || a.String() != "127.0.0.1:443" {
			t.Fatalf("NewAddr(%q, ip) = (%q, %q)", netw, a.Network(), a.String())
		}
	}
	for _, netw := range []string{"udp", "udp4", "udp6"} {
		a := NewAddr(netw, "127.0.0.1:53")
		if a.Network() != "udp" || a.String() != "127.0.0.1:53" {
			t.Fatalf("NewAddr(%q, ip) = (%q, %q)", netw, a.Network(), a.String())
		}
	}
	u := NewAddr("unix", "127.0.0.1:1234")
	if u.Network() != "unix" || u.String() != "127.0.0.1:1234" {
		t.Fatalf("NewAddr(unix, ip) = (%q, %q)", u.Network(), u.String())
	}
}
