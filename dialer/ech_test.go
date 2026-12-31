package dialer_test

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/url"
	"testing"

	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/dialer"
	anytlsdialer "github.com/daeuniverse/outbound/dialer/anytls"
	_ "github.com/daeuniverse/outbound/dialer/http"
	_ "github.com/daeuniverse/outbound/dialer/hysteria2"
	_ "github.com/daeuniverse/outbound/dialer/juicity"
	_ "github.com/daeuniverse/outbound/dialer/masque"
	_ "github.com/daeuniverse/outbound/dialer/shadowsocks"
	_ "github.com/daeuniverse/outbound/dialer/trojan"
	_ "github.com/daeuniverse/outbound/dialer/tuic"
	"github.com/daeuniverse/outbound/dialer/v2ray"
)

func makeValidECHBase64(t *testing.T) string {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.PublicKey().Bytes()
	const publicName = "cloudflare-ech.com"
	var body []byte
	body = append(body, 1)
	body = binary.BigEndian.AppendUint16(body, 0x0020)
	body = binary.BigEndian.AppendUint16(body, uint16(len(pub)))
	body = append(body, pub...)
	body = binary.BigEndian.AppendUint16(body, 4)
	body = binary.BigEndian.AppendUint16(body, 0x0001)
	body = binary.BigEndian.AppendUint16(body, 0x0001)
	body = append(body, 64)
	body = append(body, byte(len(publicName)))
	body = append(body, publicName...)
	body = binary.BigEndian.AppendUint16(body, 0)

	var cfg []byte
	cfg = binary.BigEndian.AppendUint16(cfg, 0xfe0d)
	cfg = binary.BigEndian.AppendUint16(cfg, uint16(len(body)))
	cfg = append(cfg, body...)

	var list []byte
	list = binary.BigEndian.AppendUint16(list, uint16(len(cfg)))
	list = append(list, cfg...)
	return base64.StdEncoding.EncodeToString(list)
}

func TestParseAndExportECHAcrossDialers(t *testing.T) {
	echB64 := makeValidECHBase64(t)
	echB64Esc := url.QueryEscape(echB64)
	dohEsc := url.QueryEscape("https://1.1.1.1/dns-query")

	links := []struct {
		name string
		link string
	}{
		{"vless_static", "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=tcp&sni=inner.example&ech_config=" + echB64Esc + "#vless"},
		{"vless_xray_syntax", "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=ws&sni=inner.example&ech=cloudflare-ech.com+https://1.1.1.1/dns-query#vless-ws"},
		{"vless_grpc_no_security", "vless://11111111-1111-1111-1111-111111111111@example.com:443?type=grpc&serviceName=gun&ech=1#vless-grpc"},
		{"trojan_dns", "trojan://pass@example.com:443?sni=inner.example&ech=1&ech_query_server_name=cloudflare-ech.com&ech_dns=" + dohEsc + "#trojan"},
		{"https_proxy", "https://user:pass@example.com:443?sni=inner.example&ech_config=" + echB64Esc + "#https"},
		{"anytls_dns", "anytls://pass@example.com:443?sni=inner.example&ech=1&ech_dns=" + dohEsc + "#anytls"},
		{"hysteria2_static", "hysteria2://pass@example.com:443?sni=inner.example&ech_config=" + echB64Esc + "#hy2"},
		{"tuic_dns", "tuic://11111111-1111-1111-1111-111111111111:pass@example.com:443?sni=inner.example&ech=1&ech_dns=" + dohEsc + "#tuic"},
		{"juicity_static", "juicity://11111111-1111-1111-1111-111111111111:pass@example.com:443?sni=inner.example&ech_config=" + echB64Esc + "#juicity"},
		{"masque_dns", "masque://example.com:443?sni=inner.example&ech=1&ech_dns=" + dohEsc + "#masque"},
		{"ss_v2ray_plugin", "ss://YWVzLTEyOC1nY206cGFzcw@example.com:443?plugin=v2ray-plugin%3Btls%3Bhost%3Dinner.example&ech_config=" + echB64Esc + "#ss"},
	}

	for _, tc := range links {
		t.Run(tc.name, func(t *testing.T) {
			d, prop, err := dialer.NewFromLink(tc.link)
			if err != nil {
				t.Fatalf("NewFromLink(%s): %v", tc.name, err)
			}
			if prop == nil || prop.Link == "" {
				t.Fatalf("NewFromLink(%s): empty property", tc.name)
			}
			// Re-parsing exported link must succeed and preserve ECH params.
			if _, _, err := dialer.NewFromLink(prop.Link); err != nil {
				t.Fatalf("re-parse exported link %q failed: %v", prop.Link, err)
			}
			// Verify Exported URL still carries ech / ech_config.
			u, err := url.Parse(prop.Link)
			if err != nil {
				t.Fatalf("url.Parse(%q): %v", prop.Link, err)
			}
			parsedECH, err := dialer.ParseECH(u.Query())
			if err != nil || !parsedECH.IsEnabled() {
				t.Fatalf("exported link %q lost ECH params: (%+v, %v)", prop.Link, parsedECH, err)
			}
			_ = d
		})
	}

	// Verify vmess JSON round-trip with string ECH form.
	vmessJSON, _ := json.Marshal(map[string]any{
		"v":    "2",
		"ps":   "vmess-ech",
		"add":  "example.com",
		"port": "443",
		"id":   "11111111-1111-1111-1111-111111111111",
		"aid":  "0",
		"net":  "ws",
		"tls":  "tls",
		"sni":  "inner.example",
		"ech":  "cloudflare-ech.com+https://1.1.1.1/dns-query",
	})
	vmessLink := "vmess://" + base64.RawStdEncoding.EncodeToString(vmessJSON)
	v, err := v2ray.ParseVmessURL(vmessLink)
	if err != nil {
		t.Fatalf("ParseVmessURL: %v", err)
	}
	if !v.ECH.Enabled || v.ECH.QueryServerName != "cloudflare-ech.com" || v.ECH.DNS != "https://1.1.1.1/dns-query" {
		t.Fatalf("unexpected vmess ECH: %+v", v.ECH)
	}
	v2, err := v2ray.ParseVmessURL(v.ExportToURL())
	if err != nil || v2.ECH != v.ECH {
		t.Fatalf("vmess ExportToURL round-trip lost ECH: %+v vs %+v (err=%v)", v2, v.ECH, err)
	}

	// Verify global ExtraOption.ECHDNS fills in when link enabled ECH without per-link DNS,
	// and does not activate ECH on links where ECH is disabled.
	if got := dialer.ResolveECH(ech.Options{}, &dialer.ExtraOption{ECHDNS: "https://1.1.1.1/dns-query"}); got.IsEnabled() {
		t.Fatalf("ResolveECH must not enable ECH when link has ECH disabled: %+v", got)
	}
	if got := dialer.ResolveECH(ech.Options{Enabled: true}, &dialer.ExtraOption{ECHDNS: "https://1.1.1.1/dns-query"}); got.DNS != "https://1.1.1.1/dns-query" {
		t.Fatalf("ResolveECH did not inherit global ECHDNS: %+v", got)
	}
	if got := dialer.ResolveECH(ech.Options{Enabled: true, DNS: "8.8.8.8:53"}, &dialer.ExtraOption{ECHDNS: "https://1.1.1.1/dns-query"}); got.DNS != "8.8.8.8:53" {
		t.Fatalf("ResolveECH overwrote per-link ECH DNS: %+v", got)
	}

	// Verify anytls without explicit sni falls back QueryServerName to the proxy domain.
	ad, _, err := anytlsdialer.NewAnytls("anytls://pass@ech-host.example:443?ech=1")
	if err != nil {
		t.Fatalf("NewAnytls: %v", err)
	}
	if a, ok := ad.(*anytlsdialer.Anytls); !ok || a.ECH.QueryServerName != "ech-host.example" {
		t.Fatalf("anytls default ECH QueryServerName = %+v, want ech-host.example", ad)
	}

	// Verify malformed ECH query param is rejected across protocols.
	for _, bad := range []string{
		"vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&ech=not-valid-ech",
		"trojan://pass@example.com:443?ech_config=bad",
		"hysteria2://pass@example.com:443?ech_dns=not-a-dns",
		"tuic://11111111-1111-1111-1111-111111111111:pass@example.com:443?ech=bad",
		"juicity://11111111-1111-1111-1111-111111111111:pass@example.com:443?ech_config=bad",
		"anytls://pass@example.com:443?ech=bad",
		"masque://example.com:443?ech=bad",
		"https://example.com:443?ech=bad",
		"ss://YWVzLTEyOC1nY206cGFzcw@example.com:443?ech=bad",
	} {
		if _, _, err := dialer.NewFromLink(bad); err == nil {
			t.Fatalf("expected error for invalid ECH link %q", bad)
		}
	}
}
