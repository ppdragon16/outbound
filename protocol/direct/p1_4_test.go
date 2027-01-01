package direct

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
)

func TestIPVersionNormalizeAndOrdering(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want IPVersion
	}{
		{"", IPVersionDual},
		{"dual", IPVersionDual},
		{"prefer-ipv4", IPVersionPrefer4},
		{"prefer_ipv6", IPVersionPrefer6},
		{"ipv4-only", IPVersionOnly4},
		{"v6", IPVersionOnly6},
	} {
		got, err := NormalizeIPVersion(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeIPVersion(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	if _, err := NormalizeIPVersion("bogus"); err == nil {
		t.Fatal("expected invalid ip_version error")
	}

	addrs := []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("2001:db8::1")}
	p6, err := orderIPs("example.com", addrs, IPVersionPrefer6)
	if err != nil || p6[0] != "2001:db8::1" || p6[1] != "1.1.1.1" {
		t.Fatalf("prefer_ipv6 order = %v, err=%v", p6, err)
	}
	o4, err := orderIPs("example.com", addrs, IPVersionOnly4)
	if err != nil || len(o4) != 1 || o4[0] != "1.1.1.1" {
		t.Fatalf("ipv4_only order = %v, err=%v", o4, err)
	}
	o6, err := orderIPs("example.com", addrs, IPVersionOnly6)
	if err != nil || len(o6) != 1 || o6[0] != "2001:db8::1" {
		t.Fatalf("ipv6_only order = %v, err=%v", o6, err)
	}

	d4 := NewDirectDialer(Option{IPVersion: IPVersionOnly4})
	if _, err := d4.DialContext(context.Background(), "tcp", "[2001:db8::1]:443"); err == nil {
		t.Fatal("expected ipv4_only to reject literal IPv6")
	}
	d6 := NewDirectDialer(Option{IPVersion: IPVersionOnly6})
	if _, err := d6.DialContext(context.Background(), "tcp", "127.0.0.1:443"); err == nil {
		t.Fatal("expected ipv6_only to reject literal IPv4")
	}
}

func TestValidateDomainResolver(t *testing.T) {
	for _, valid := range []string{"1.1.1.1", "1.1.1.1:5353", "udp://8.8.8.8", "tcp://[2001:4860:4860::8888]:53"} {
		if err := ValidateDomainResolver(valid); err != nil {
			t.Fatalf("ValidateDomainResolver(%q) failed: %v", valid, err)
		}
	}
	for _, bad := range []string{"https://1.1.1.1/dns-query", "udp://1.1.1.1:99999", "udp://1.1.1.1/path"} {
		if err := ValidateDomainResolver(bad); err == nil {
			t.Fatalf("expected error for invalid domain_resolver %q", bad)
		}
	}
}

func startMockADNSServer(t *testing.T, answerIP netip.Addr) (addr string, hits *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	hits = &atomic.Int32{}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			hits.Add(1)
			// Find end of question section.
			off := 12
			for off < n && buf[off] != 0 {
				off += int(buf[off]) + 1
			}
			if off+5 > n {
				continue
			}
			qtype := binary.BigEndian.Uint16(buf[off+1 : off+3])
			qEnd := off + 5

			resp := make([]byte, 0, qEnd+16)
			resp = append(resp, buf[:qEnd]...)
			binary.BigEndian.PutUint16(resp[2:4], 0x8180) // standard response, no error
			binary.BigEndian.PutUint16(resp[4:6], 1)      // QDCOUNT=1
			if qtype == 1 && answerIP.Is4() {
				binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
				ip4 := answerIP.As4()
				resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
				resp = append(resp, ip4[:]...)
			} else {
				binary.BigEndian.PutUint16(resp[6:8], 0)
			}
			_, _ = pc.WriteTo(resp, from)
		}
	}()
	return pc.LocalAddr().String(), hits
}

func TestPerNodeDomainResolverAndBindInterface(t *testing.T) {
	dnsAddr, hits := startMockADNSServer(t, netip.MustParseAddr("127.0.0.1"))

	var boundCount atomic.Int32
	var lastIface atomic.Value
	oldBind := netproxy.BindToDeviceControl
	netproxy.BindToDeviceControl = func(_ syscall.RawConn, iface string) error {
		boundCount.Add(1)
		lastIface.Store(iface)
		return nil
	}
	t.Cleanup(func() { netproxy.BindToDeviceControl = oldBind })

	d := NewDirectDialer(Option{
		BindInterface:  "eth-test0",
		IPVersion:      IPVersionOnly4,
		DomainResolver: "udp://" + dnsAddr,
	})
	addrs, err := ResolveUDPAddrsWithDialer(context.Background(), d, "node.invalid:443")
	if err != nil {
		t.Fatalf("ResolveUDPAddrsWithDialer: %v", err)
	}
	if len(addrs) != 1 || addrs[0].String() != "127.0.0.1:443" {
		t.Fatalf("resolved = %v, want [127.0.0.1:443]", addrs)
	}
	if hits.Load() == 0 {
		t.Fatal("expected per-node domain_resolver to receive query")
	}
	if boundCount.Load() == 0 || lastIface.Load() != "eth-test0" {
		t.Fatalf("expected BindToDeviceControl called with eth-test0, count=%d last=%v", boundCount.Load(), lastIface.Load())
	}

	// ListenPacket must also invoke BindToDeviceControl.
	before := boundCount.Load()
	pc, err := d.ListenPacket(context.Background(), "")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	_ = pc.Close()
	if boundCount.Load() <= before {
		t.Fatal("expected ListenPacket to invoke BindToDeviceControl")
	}

	// TCP dial must also invoke BindToDeviceControl.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			_ = c.Close()
		}
	}()
	before = boundCount.Load()
	conn, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	_ = conn.Close()
	if boundCount.Load() <= before {
		t.Fatal("expected DialContext to invoke BindToDeviceControl")
	}
	if !strings.Contains(lastIface.Load().(string), "eth-test0") {
		t.Fatalf("unexpected iface: %v", lastIface.Load())
	}
}
