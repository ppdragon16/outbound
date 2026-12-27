package socks

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
)

func TestAppendParseAddr(t *testing.T) {
	tests := []struct {
		name string
		addr string
		want []byte
	}{
		{
			name: "ipv4",
			addr: "1.2.3.4:443",
			want: []byte{ATypIP4, 1, 2, 3, 4, 0x01, 0xbb},
		},
		{
			name: "ipv6",
			addr: "[2001:db8::1]:8080",
			want: func() []byte {
				a := netip.MustParseAddr("2001:db8::1").As16()
				out := append([]byte{ATypIP6}, a[:]...)
				return append(out, 0x1f, 0x90)
			}(),
		},
		{
			name: "ipv4-mapped ipv6 unmaps to ipv4",
			addr: "[::ffff:1.2.3.4]:80",
			want: []byte{ATypIP4, 1, 2, 3, 4, 0x00, 0x50},
		},
		{
			name: "domain",
			addr: "speed.cloudflare.com:443",
			want: append(append([]byte{ATypDomain, byte(len("speed.cloudflare.com"))}, "speed.cloudflare.com"...), 0x01, 0xbb),
		},
		{
			name: "numeric-ish invalid ipv4 falls back to domain",
			addr: "123.456:80",
			want: append(append([]byte{ATypDomain, byte(len("123.456"))}, "123.456"...), 0x00, 0x50),
		},
		{
			name: "max 255 byte domain",
			addr: strings.Repeat("a", 255) + ":53",
			want: append(append([]byte{ATypDomain, 255}, strings.Repeat("a", 255)...), 0x00, 0x35),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stack [260]byte
			got, err := AppendParseAddr(tc.addr, stack[:0])
			if err != nil {
				t.Fatalf("AppendParseAddr(%q): %v", tc.addr, err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Fatalf("AppendParseAddr(%q) = %x, want %x", tc.addr, got, tc.want)
			}

			parsed, err := ParseAddr(tc.addr)
			if err != nil {
				t.Fatalf("ParseAddr(%q): %v", tc.addr, err)
			}
			if !bytes.Equal(parsed, tc.want) {
				t.Fatalf("ParseAddr(%q) = %x, want %x", tc.addr, parsed, tc.want)
			}
		})
	}
}

func TestAppendParseAddrErrorsLeaveBufUntouched(t *testing.T) {
	cases := []string{
		"no-port",
		":443",
		"example.com:notaport",
		"example.com:70000",
		strings.Repeat("b", 256) + ":443",
	}
	for _, addr := range cases {
		t.Run(addr, func(t *testing.T) {
			prefix := []byte{0xaa, 0xbb}
			buf := append(make([]byte, 0, 262), prefix...)
			got, err := AppendParseAddr(addr, buf)
			if err == nil {
				t.Fatalf("AppendParseAddr(%q) succeeded, want error", addr)
			}
			if !bytes.Equal(got, prefix) {
				t.Fatalf("AppendParseAddr(%q) mutated buf to %x, want %x", addr, got, prefix)
			}
		})
	}
}

func TestAppendParseAddrAllocs(t *testing.T) {
	cases := []struct {
		name string
		addr string
	}{
		{"ipv4", "1.2.3.4:443"},
		{"ipv6", "[2001:db8::1]:8080"},
		{"domain", "speed.cloudflare.com:443"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stack [260]byte
			allocs := testing.AllocsPerRun(100, func() {
				if _, err := AppendParseAddr(tc.addr, stack[:0]); err != nil {
					t.Fatal(err)
				}
			})
			if allocs != 0 {
				t.Fatalf("AppendParseAddr(%s) allocs = %.2f, want 0", tc.name, allocs)
			}
		})
	}
}
