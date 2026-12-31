package v2ray

import (
	"context"
	"encoding/base64"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/protocol/vless"
)

func TestV2RayShadowTLSV2V3AndStrict(t *testing.T) {
	_ = vless.NewDialer

	// VLESS URL round-trip with stls=3 and stlsstrict=1.
	orig := "vless://00000000-0000-0000-0000-000000000000@127.0.0.1:443?type=tcp&security=none&sni=inner.example&stls=3&stlspass=pw&stlsni=camo.example&stlsstrict=1#v-stls"
	v, err := ParseVlessURL(orig)
	if err != nil {
		t.Fatalf("ParseVlessURL: %v", err)
	}
	if v.Stls != "3" || v.StlsPass != "pw" || v.StlsSni != "camo.example" || !v.StlsStrict {
		t.Fatalf("unexpected VLESS stls fields: %+v", v)
	}
	v2, err := ParseVlessURL(v.ExportToURL())
	if err != nil {
		t.Fatalf("re-parse: %v", err)
	}
	if v2.Stls != "3" || v2.StlsPass != "pw" || v2.StlsSni != "camo.example" || !v2.StlsStrict {
		t.Fatalf("round-trip mismatch: %+v", v2)
	}

	// Legacy VMess URL parsing with stls params.
	legacyBody := base64.RawURLEncoding.EncodeToString([]byte("auto:00000000-0000-0000-0000-000000000000@127.0.0.1:443"))
	vm, err := ParseVmessURL("vmess://" + legacyBody + "?obfs=tcp&stls=2&stlspass=vmpw&stlsni=vm.example&stlsstrict=1")
	if err != nil {
		t.Fatalf("ParseVmessURL legacy: %v", err)
	}
	if vm.Stls != "2" || vm.StlsPass != "vmpw" || vm.StlsSni != "vm.example" || !vm.StlsStrict {
		t.Fatalf("unexpected legacy VMess stls fields: %+v", vm)
	}

	// stls=2 handshake emits TLS ClientHello using global UtlsImitate fallback.
	v.Stls = "2"
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	parent := &pipeParentDialer{clientConn: c1, serverConn: c2}
	d, err := v.Dialer(&dialer.ExtraOption{UtlsImitate: "firefox"}, parent)
	if err != nil {
		t.Fatalf("V2Ray.Dialer stls=2: %v", err)
	}

	firstCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 5)
		_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := c2.Read(buf)
		firstCh <- buf[:n]
		_ = c2.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = d.DialContext(ctx, "tcp", "target.example.com:80")
	first := <-firstCh
	if len(first) < 2 || first[0] != 0x16 || first[1] != 0x03 {
		t.Fatalf("expected TLS ClientHello from ShadowTLS v2, got %x", first)
	}

	// Verify stlsni falls back to s.Add when both StlsSni and SNI are empty.
	vFallback := &V2Ray{
		Protocol: "vless",
		Add:      "127.0.0.1",
		Port:     "443",
		ID:       "00000000-0000-0000-0000-000000000000",
		Net:      "tcp",
		TLS:      "tls",
		Stls:     "3",
		StlsPass: "pw",
	}
	opt := &dialer.ExtraOption{
		TlsFragment:         true,
		TlsFragmentLength:   "10-20",
		TlsFragmentInterval: "0-1",
	}
	if _, err := vFallback.Dialer(opt, parent); err != nil {
		t.Fatalf("V2Ray.Dialer fallback: %v", err)
	}
	if !opt.TlsFragment {
		t.Fatal("V2Ray.Dialer must not mutate caller ExtraOption.TlsFragment")
	}
}
