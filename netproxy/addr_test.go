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
