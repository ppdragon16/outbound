package v2ray

import (
	"encoding/base64"
	"strings"
	"testing"
)

// TestParseVlessURLTransportCase pins the case-insensitive transport names:
// a link written with type=GRPC used to lose the service name it carries.
func TestParseVlessURLTransportCase(t *testing.T) {
	for _, tt := range []struct {
		link string
		want string
	}{
		{"vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?type=grpc&serviceName=svc", "svc"},
		{"vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?type=GRPC&serviceName=svc", "svc"},
		{"vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?type=meek&url=https%3A%2F%2Fa.example%2Fb", "https://a.example/b"},
		{"vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?type=MEEK&url=https%3A%2F%2Fa.example%2Fb", "https://a.example/b"},
	} {
		data, err := ParseVlessURL(tt.link)
		if err != nil {
			t.Fatalf("ParseVlessURL(%q): %v", tt.link, err)
		}
		if data.Path != tt.want {
			t.Fatalf("ParseVlessURL(%q).Path = %q, want %q", tt.link, data.Path, tt.want)
		}
	}
}

// TestExportVmessURLHasNoPadding pins the vmess export: trimming a single '='
// from padded base64 left an invalid body whenever the JSON needed two.
func TestExportVmessURLHasNoPadding(t *testing.T) {
	for i := 0; i < 8; i++ {
		s := &V2Ray{Protocol: "vmess", Ps: strings.Repeat("x", i), Add: "example.com", Port: "443"}
		link := s.ExportToURL()
		if !strings.HasPrefix(link, "vmess://") {
			t.Fatalf("ExportToURL = %q, want a vmess link", link)
		}
		body := strings.TrimPrefix(link, "vmess://")
		if strings.Contains(body, "=") {
			t.Fatalf("vmess export carries base64 padding: %q", link)
		}
		if _, err := base64.RawStdEncoding.DecodeString(body); err != nil {
			t.Fatalf("vmess export is not raw base64: %q: %v", link, err)
		}
	}
}

func TestParseVlessPacketEncodingVisionUDP443AndEarlyData(t *testing.T) {
	link := "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?type=ws&security=tls&flow=xtls-rprx-vision-udp443&packet_encoding=xudp&ed=2048&eh=X-Early-Data&path=%2Fws"
	v, err := ParseVlessURL(link)
	if err != nil {
		t.Fatal(err)
	}
	if v.Flow != "xtls-rprx-vision-udp443" || v.PacketEncoding != "xudp" || int(v.MaxEarlyData) != 2048 || v.EarlyDataHeaderName != "X-Early-Data" {
		t.Fatalf("unexpected parsed vless: %+v", v)
	}
	reparsed, err := ParseVlessURL(v.ExportToURL())
	if err != nil {
		t.Fatal(err)
	}
	if reparsed.PacketEncoding != "xudp" || int(reparsed.MaxEarlyData) != 2048 || reparsed.EarlyDataHeaderName != "X-Early-Data" {
		t.Fatalf("round trip failed: %+v (%q)", reparsed, v.ExportToURL())
	}
}
