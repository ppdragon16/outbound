package socks5

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"github.com/daeuniverse/outbound/pool"
)

func TestWriteAddrParity(t *testing.T) {
	cases := []string{
		"1.2.3.4:443",
		"[2001:db8::1]:8080",
		"[::ffff:1.2.3.4]:80",
		"speed.cloudflare.com:443",
		"123.456:80",
		strings.Repeat("a", 255) + ":53",
	}

	for _, addr := range cases {
		t.Run(addr, func(t *testing.T) {
			info, err := AddressFromString(addr)
			if err != nil {
				t.Fatalf("AddressFromString(%q): %v", addr, err)
			}

			var inplace [260]byte
			n, err := WriteAddrInfoInplace(info, inplace[:])
			if err != nil {
				t.Fatalf("WriteAddrInfoInplace(%q): %v", addr, err)
			}
			want := inplace[:n]

			var buf1 bytes.Buffer
			if err := WriteAddrInfo(info, &buf1); err != nil {
				t.Fatalf("WriteAddrInfo(%q): %v", addr, err)
			}
			if !bytes.Equal(buf1.Bytes(), want) {
				t.Fatalf("WriteAddrInfo(%q) = %x, want %x", addr, buf1.Bytes(), want)
			}

			var buf2 bytes.Buffer
			if err := WriteAddr(addr, &buf2); err != nil {
				t.Fatalf("WriteAddr(%q): %v", addr, err)
			}
			if !bytes.Equal(buf2.Bytes(), want) {
				t.Fatalf("WriteAddr(%q) = %x, want %x", addr, buf2.Bytes(), want)
			}
		})
	}
}

func TestWriteAddrErrorsNoPartialWrite(t *testing.T) {
	infoCases := []struct {
		name string
		info AddressInfo
	}{
		{
			name: "ipv4 mismatch with ipv6",
			info: AddressInfo{Type: AddressTypeIPv4, IP: netip.MustParseAddr("2001:db8::1"), Port: 80},
		},
		{
			name: "ipv4 zero addr",
			info: AddressInfo{Type: AddressTypeIPv4, Port: 80},
		},
		{
			name: "ipv6 mismatch with ipv4",
			info: AddressInfo{Type: AddressTypeIPv6, IP: netip.MustParseAddr("1.2.3.4"), Port: 80},
		},
		{
			name: "domain too long",
			info: AddressInfo{Type: AddressTypeDomain, Hostname: strings.Repeat("x", 256), Port: 443},
		},
		{
			name: "unsupported address type",
			info: AddressInfo{Type: AddressType(99), Port: 443},
		},
	}

	for _, tc := range infoCases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := WriteAddrInfo(&tc.info, &buf); err == nil {
				t.Fatalf("WriteAddrInfo(%s) succeeded, want error", tc.name)
			}
			if buf.Len() != 0 {
				t.Fatalf("WriteAddrInfo(%s) wrote %d bytes on error, want 0", tc.name, buf.Len())
			}
		})
	}

	addrCases := []string{
		"no-port",
		"example.com:notaport",
		"example.com:70000",
		strings.Repeat("b", 256) + ":443",
	}
	for _, addr := range addrCases {
		t.Run(addr, func(t *testing.T) {
			var buf bytes.Buffer
			if err := WriteAddr(addr, &buf); err == nil {
				t.Fatalf("WriteAddr(%q) succeeded, want error", addr)
			}
			if buf.Len() != 0 {
				t.Fatalf("WriteAddr(%q) wrote %d bytes on error, want 0", addr, buf.Len())
			}
		})
	}
}

func TestWriteAddrAllocs(t *testing.T) {
	cases := []struct {
		name string
		addr string
	}{
		{"ipv4", "1.2.3.4:443"},
		{"ipv6", "[2001:db8::1]:8080"},
		{"domain", "speed.cloudflare.com:443"},
	}

	for _, tc := range cases {
		info, err := AddressFromString(tc.addr)
		if err != nil {
			t.Fatalf("AddressFromString(%q): %v", tc.addr, err)
		}

		t.Run(tc.name+"/bytes.Buffer", func(t *testing.T) {
			var buf bytes.Buffer
			buf.Grow(260)

			allocs := testing.AllocsPerRun(100, func() {
				buf.Reset()
				if err := WriteAddrInfo(info, &buf); err != nil {
					t.Fatal(err)
				}
			})
			if allocs != 0 {
				t.Fatalf("WriteAddrInfo(%s) bytes.Buffer allocs = %.2f, want 0", tc.name, allocs)
			}

			allocs = testing.AllocsPerRun(100, func() {
				buf.Reset()
				if err := WriteAddr(tc.addr, &buf); err != nil {
					t.Fatal(err)
				}
			})
			if allocs != 0 {
				t.Fatalf("WriteAddr(%s) bytes.Buffer allocs = %.2f, want 0", tc.name, allocs)
			}
		})

		t.Run(tc.name+"/PooledBuffer", func(t *testing.T) {
			buf := pool.NewPooledBuffer()
			defer buf.Reset()
			buf.Grow(260)

			allocs := testing.AllocsPerRun(100, func() {
				buf.Next(buf.Len())
				if err := WriteAddrInfo(info, buf); err != nil {
					t.Fatal(err)
				}
			})
			if allocs != 0 {
				t.Fatalf("WriteAddrInfo(%s) PooledBuffer allocs = %.2f, want 0", tc.name, allocs)
			}

			allocs = testing.AllocsPerRun(100, func() {
				buf.Next(buf.Len())
				if err := WriteAddr(tc.addr, buf); err != nil {
					t.Fatal(err)
				}
			})
			if allocs != 0 {
				t.Fatalf("WriteAddr(%s) PooledBuffer allocs = %.2f, want 0", tc.name, allocs)
			}
		})
	}
}
