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

func TestVlessHTTP2AndWebSocketRoundTripAndSmuxBrutalOmitted(t *testing.T) {
	// http2 must preserve path & host across ExportToURL.
	h2Link := "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?type=http2&security=tls&path=%2Fh2&host=h2.example&smux=0&brutal_up=100&brutal_down=100"
	v, err := ParseVlessURL(h2Link)
	if err != nil {
		t.Fatal(err)
	}
	if v.Smux || v.SmuxBrutal {
		t.Fatalf("expected smux=0 to disable smux and brutal, got %+v", v)
	}
	exported := v.ExportToURL()
	if strings.Contains(exported, "brutal_up=") || strings.Contains(exported, "brutal_down=") {
		t.Fatalf("exported URL leaked stale brutal params: %q", exported)
	}
	reparsed, err := ParseVlessURL(exported)
	if err != nil {
		t.Fatal(err)
	}
	if reparsed.Path != "/h2" || reparsed.Host != "h2.example" {
		t.Fatalf("http2 round trip lost path/host: %+v (%q)", reparsed, exported)
	}

	// websocket alias with ed/eh must survive ExportToURL.
	wsLink := "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?type=websocket&security=tls&path=%2Fws&ed=1024&eh=X-ED"
	w, err := ParseVlessURL(wsLink)
	if err != nil {
		t.Fatal(err)
	}
	wExp := w.ExportToURL()
	if !strings.Contains(wExp, "ed=1024") || !strings.Contains(wExp, "eh=X-ED") {
		t.Fatalf("websocket export dropped ed/eh: %q", wExp)
	}
}

func TestParseVMessLegacyIPv6AndFragment(t *testing.T) {
	id, host, port, ok := parseVMessLegacy("auto:11111111-2222-3333-4444-555555555555@[2001:db8::1]:443")
	if !ok || id != "11111111-2222-3333-4444-555555555555" || host != "2001:db8::1" || port != "443" {
		t.Fatalf("parseVMessLegacy IPv6 = (%q, %q, %q, %v)", id, host, port, ok)
	}
	raw := base64.RawStdEncoding.EncodeToString([]byte("auto:11111111-2222-3333-4444-555555555555@[2001:db8::1]:443"))
	v, err := ParseVmessURL("vmess://" + raw + "#frag")
	if err != nil {
		t.Fatalf("ParseVmessURL legacy with fragment: %v", err)
	}
	if v.Add != "2001:db8::1" || string(v.Port) != "443" {
		t.Fatalf("unexpected legacy vmess: add=%q port=%q", v.Add, v.Port)
	}
}

func TestV2RaySecurityValidationH2SNIGrpcExportAndVmessDefaults(t *testing.T) {
	// 1. Unknown security must fail in Dialer() instead of silently downgrading to plaintext.
	bad := &V2Ray{Protocol: "vless", ID: "b831381d-6324-4d53-ad4f-8cda48b30811", Add: "example.com", Port: "443", Net: "tcp", TLS: "relity"}
	if _, err := bad.Dialer(nil, nil); err == nil {
		t.Fatal("expected error for unknown security=relity")
	}

	// 2. utls security is only allowed on meek.
	badUTLS := &V2Ray{Protocol: "vless", ID: "b831381d-6324-4d53-ad4f-8cda48b30811", Add: "example.com", Port: "443", Net: "tcp", TLS: "utls"}
	if _, err := badUTLS.Dialer(nil, nil); err == nil {
		t.Fatal("expected error for security=utls on tcp")
	}

	// 3. vless + grpc ExportToURL preserves host.
	g, err := ParseVlessURL("vless://b831381d-6324-4d53-ad4f-8cda48b30811@1.2.3.4:443?type=grpc&security=tls&host=grpc.example.com&serviceName=gun")
	if err != nil {
		t.Fatal(err)
	}
	g2, err := ParseVlessURL(g.ExportToURL())
	if err != nil || g2.Host != "grpc.example.com" {
		t.Fatalf("vless grpc round-trip lost host: %+v err=%v url=%q", g2, err, g.ExportToURL())
	}

	// 4. effectiveSNI falls back SNI -> Host.
	h2 := &V2Ray{Add: "1.2.3.4", Host: "cdn.example.com"}
	if got := h2.effectiveSNI(); got != "cdn.example.com" {
		t.Fatalf("effectiveSNI() = %q, want cdn.example.com", got)
	}

	// 5. ParseVmessURL defaults empty/none Net to "tcp" and parses legacy ?tls=true / ?security=tls.
	for _, q := range []string{"#frag", "?obfs=none&tls=true", "?obfs=websocket&security=tls"} {
		body := base64.RawStdEncoding.EncodeToString([]byte("auto:11111111-2222-3333-4444-555555555555@example.com:443"))
		v, err := ParseVmessURL("vmess://" + body + q)
		if err != nil {
			t.Fatalf("ParseVmessURL(%q): %v", q, err)
		}
		if q == "#frag" && v.Net != "tcp" {
			t.Fatalf("empty obfs Net = %q, want tcp", v.Net)
		}
		if strings.Contains(q, "obfs=none") && (v.Net != "tcp" || v.TLS != "tls") {
			t.Fatalf("obfs=none&tls=true got net=%q tls=%q", v.Net, v.TLS)
		}
		if strings.Contains(q, "security=tls") && (v.Net != "ws" || v.TLS != "tls") {
			t.Fatalf("obfs=websocket&security=tls got net=%q tls=%q", v.Net, v.TLS)
		}
	}
	jsonNoNet := base64.RawStdEncoding.EncodeToString([]byte(`{"add":"example.com","port":"443","id":"11111111-2222-3333-4444-555555555555"}`))
	vj, err := ParseVmessURL("vmess://" + jsonNoNet)
	if err != nil || vj.Net != "tcp" {
		t.Fatalf("JSON vmess without net = (%+v, %v), want Net=tcp", vj, err)
	}
}
