package v2ray

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/transport/xhttp"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

func TestVlessXHTTPParseExportAndDialer(t *testing.T) {
	extraJSON := `{"headers":{"X-Custom":"val"},"noGRPCHeader":true,"xPaddingBytes":"100-500","xmux":{"maxConnections":"2","maxConcurrency":"4","hKeepAlivePeriod":30},"downloadSettings":{"address":"dl.example.com","port":8443,"security":"tls","tlsSettings":{"serverName":"dl.example.com","alpn":["h3"],"allowInsecure":true},"xhttpSettings":{"path":"/dl","extra":{"xmux":{"maxConnections":1}}}}}`
	link := "vless://11111111-1111-1111-1111-111111111111@up.example.com:443?type=xhttp&security=tls&sni=up.example.com&host=up.example.com&path=%2Fup&mode=stream-up&alpn=h2&extra=" + url.QueryEscape(extraJSON) + "#xhttp-test"

	v, err := ParseVlessURL(link)
	if err != nil {
		t.Fatalf("ParseVlessURL: %v", err)
	}
	if v.Net != "xhttp" || v.Mode != "stream-up" || v.Extra == "" {
		t.Fatalf("unexpected parsed fields: net=%q mode=%q extra=%q", v.Net, v.Mode, v.Extra)
	}

	exported := v.ExportToURL()
	v2, err := ParseVlessURL(exported)
	if err != nil {
		t.Fatalf("re-parse ExportToURL: %v", err)
	}
	if v2.Mode != v.Mode || v2.Extra != v.Extra || v2.Path != v.Path || v2.Host != v.Host {
		t.Fatalf("round-trip mismatch:\n got=%+v\nwant=%+v", v2, v)
	}

	// Verify Dialer builds a full VLESS+XHTTP stack without error.
	d, err := v.Dialer(&dialer.ExtraOption{}, nil)
	if err != nil {
		t.Fatalf("Dialer: %v", err)
	}
	if d == nil {
		t.Fatal("expected non-nil dialer")
	}
	_ = d.Disconnect()

	// Verify splithttp alias and direct xhttp.Dialer error on invalid extra JSON.
	if _, err := ParseVlessURL("vless://11111111-1111-1111-1111-111111111111@example.com:443?type=splithttp&extra=not-json"); err == nil {
		t.Fatal("expected error for invalid extra JSON")
	}

	// Verify flow + xhttp is rejected.
	vFlow, err := ParseVlessURL("vless://11111111-1111-1111-1111-111111111111@example.com:443?type=xhttp&security=tls&flow=xtls-rprx-vision")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vFlow.Dialer(&dialer.ExtraOption{}, nil); err == nil {
		t.Fatal("expected error for xhttp with flow=xtls-rprx-vision")
	}

	// Verify vmess JSON round-trip preserves mode and extra.
	raw, _ := json.Marshal(map[string]any{
		"v":     "2",
		"ps":    "vmess-xhttp",
		"add":   "example.com",
		"port":  "443",
		"id":    "11111111-1111-1111-1111-111111111111",
		"aid":   "0",
		"net":   "xhttp",
		"tls":   "tls",
		"path":  "/x",
		"mode":  "packet-up",
		"extra": `{"noGRPCHeader":true}`,
	})
	vm, err := ParseVmessURL("vmess://" + base64.RawStdEncoding.EncodeToString(raw))
	if err != nil {
		t.Fatalf("ParseVmessURL: %v", err)
	}
	if vm.Mode != "packet-up" || vm.Extra != `{"noGRPCHeader":true}` {
		t.Fatalf("unexpected vmess xhttp fields: %+v", vm)
	}
	if _, err := xhttp.ParseExtraJSON(vm.Extra); err != nil {
		t.Fatalf("ParseExtraJSON: %v", err)
	}
}

func makeSelfSignedCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestVlessXHTTPDownloadSettingsIsolationAndRealityALPN(t *testing.T) {
	// alpn=http/1.1 with security=reality must be rejected.
	vReality, err := ParseVlessURL("vless://11111111-1111-1111-1111-111111111111@example.com:443?type=xhttp&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sni=example.com&alpn=http/1.1")
	if err != nil {
		t.Fatalf("ParseVlessURL reality: %v", err)
	}
	if _, err := vReality.Dialer(&dialer.ExtraOption{}, nil); err == nil {
		t.Fatal("expected error for security=reality with alpn=http/1.1")
	}

	// Start a local self-signed TLS H2 primary server and download server.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	upSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})}
	_ = http2.ConfigureServer(upSrv, &http2.Server{})
	go func() {
		_ = upSrv.Serve(tls.NewListener(upLn, &tls.Config{
			NextProtos:   []string{"h2"},
			Certificates: []tls.Certificate{makeSelfSignedCert(t, "up.internal")},
		}))
	}()
	defer upSrv.Close()
	upHost, upPortStr, _ := net.SplitHostPort(upLn.Addr().String())

	// Primary has allowInsecure=true and a custom Host/SNI, while downloadSettings
	// points to a different self-signed address without allowInsecure. Handshake
	// must fail with a certificate verification error if AllowInsecure did not leak.
	cert := makeSelfSignedCert(t, "dl.internal")
	dlTLSLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dlTLSLn.Close()
	dlSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})}
	_ = http2.ConfigureServer(dlSrv, &http2.Server{})
	go func() {
		_ = dlSrv.Serve(tls.NewListener(dlTLSLn, &tls.Config{
			NextProtos:   []string{"h2"},
			Certificates: []tls.Certificate{cert},
		}))
	}()
	defer dlSrv.Close()

	dlHost, dlPortStr, err := net.SplitHostPort(dlTLSLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	dlPort, _ := strconv.Atoi(dlPortStr)

	extraBytes, _ := json.Marshal(map[string]any{
		"downloadSettings": map[string]any{
			"address":  dlHost,
			"port":     dlPort,
			"security": "tls",
			"tlsSettings": map[string]any{
				"alpn": []string{"h2"},
			},
		},
	})
	link := "vless://11111111-1111-1111-1111-111111111111@" + upHost + ":" + upPortStr + "?type=xhttp&security=tls&sni=up.internal&host=primary-only.example&allowInsecure=1&mode=stream-up&alpn=h2&extra=" + url.QueryEscape(string(extraBytes))
	v, err := ParseVlessURL(link)
	if err != nil {
		t.Fatalf("ParseVlessURL: %v", err)
	}
	d, err := v.Dialer(&dialer.ExtraOption{}, direct.Direct)
	if err != nil {
		t.Fatalf("Dialer: %v", err)
	}
	defer d.Disconnect()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, dialErr := d.DialContext(ctx, "tcp", "example.com:443")
	if dialErr == nil {
		_ = conn.Close()
		t.Fatal("expected TLS verification failure when downloadSettings omits allowInsecure")
	}
	var unk x509.UnknownAuthorityError
	if !errors.As(dialErr, &unk) && !strings.Contains(dialErr.Error(), "certificate") {
		t.Fatalf("expected x509 certificate verification error, got: %v", dialErr)
	}

	// Start a plaintext H2C download server and verify primary Host/SNI/AllowInsecure/security
	// do not leak when downloadSettings sets security=none and a different port.
	hostCh := make(chan string, 1)
	h2cLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer h2cLn.Close()
	h2cSrv := &http.Server{Handler: h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case hostCh <- r.Host:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}), &http2.Server{})}
	go func() { _ = h2cSrv.Serve(h2cLn) }()
	defer h2cSrv.Close()

	h2cHost, h2cPortStr, _ := net.SplitHostPort(h2cLn.Addr().String())
	h2cPort, _ := strconv.Atoi(h2cPortStr)
	extraPlain, _ := json.Marshal(map[string]any{
		"downloadSettings": map[string]any{
			"address":  h2cHost,
			"port":     h2cPort,
			"security": "none",
			"tlsSettings": map[string]any{
				"alpn": []string{"h2"},
			},
		},
	})
	plainLink := "vless://11111111-1111-1111-1111-111111111111@" + upHost + ":" + upPortStr + "?type=xhttp&security=tls&sni=up.internal&host=primary-only.example&allowInsecure=1&mode=stream-up&alpn=h2&extra=" + url.QueryEscape(string(extraPlain))
	vp, err := ParseVlessURL(plainLink)
	if err != nil {
		t.Fatalf("ParseVlessURL plain download: %v", err)
	}
	dp, err := vp.Dialer(&dialer.ExtraOption{}, direct.Direct)
	if err != nil {
		t.Fatalf("Dialer plain download: %v", err)
	}
	defer dp.Disconnect()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	conn, err = dp.DialContext(ctx2, "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("DialContext plain download: %v", err)
	}
	defer conn.Close()
	select {
	case gotHost := <-hostCh:
		if gotHost == "primary-only.example" || gotHost == "up.internal" {
			t.Fatalf("primary Host/SNI leaked to download endpoint: got %q", gotHost)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("download H2C server did not receive request")
	}
}

func TestV2RayStep4Regressions(t *testing.T) {
	// 1. xhttp ExportToURL preserves alpn and fp even when security=none.
	vNone := &V2Ray{
		Protocol:    "vless",
		Add:         "example.com",
		Port:        "80",
		ID:          "11111111-1111-1111-1111-111111111111",
		Net:         "xhttp",
		TLS:         "none",
		Alpn:        "h2",
		Fingerprint: "chrome",
	}
	exported := vNone.ExportToURL()
	u, err := url.Parse(exported)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("alpn") != "h2" || u.Query().Get("fp") != "chrome" {
		t.Fatalf("xhttp security=none export dropped alpn/fp: %q", exported)
	}

	// 2. httpupgrade falls back serverName to Host when SNI is empty.
	vHU := &V2Ray{
		Protocol: "vless",
		Add:      "127.0.0.1",
		Port:     "443",
		ID:       "11111111-1111-1111-1111-111111111111",
		Net:      "httpupgrade",
		TLS:      "tls",
		Host:     "cdn.example.com",
		Path:     "/up",
	}
	if _, err := vHU.Dialer(&dialer.ExtraOption{}, direct.Direct); err != nil {
		t.Fatalf("httpupgrade dialer with empty SNI failed: %v", err)
	}

	// 3. XHTTP downloadSettings.tlsSettings.echConfigList parses query values ("auto", domain+DoH, and rejects invalid).
	for _, tc := range []struct {
		name    string
		echVal  string
		wantErr bool
	}{
		{"enabled", "1", false},
		{"doh", "cloudflare-ech.com+https://1.1.1.1/dns-query", false},
		{"invalid", "cloudflare-ech.com+not-a-dns-url", true},
	} {
		t.Run("download_ech_"+tc.name, func(t *testing.T) {
			extra := `{"downloadSettings":{"address":"127.0.0.1","port":8443,"security":"tls","tlsSettings":{"serverName":"dl.example.com","echConfigList":"` + tc.echVal + `"}}}`
			v := &V2Ray{
				Protocol: "vless",
				Add:      "127.0.0.1",
				Port:     "443",
				ID:       "11111111-1111-1111-1111-111111111111",
				Net:      "xhttp",
				TLS:      "tls",
				SNI:      "up.example.com",
				Extra:    extra,
			}
			_, err := v.Dialer(&dialer.ExtraOption{}, direct.Direct)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for echConfigList=%q", tc.echVal)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for echConfigList=%q: %v", tc.echVal, err)
			}
		})
	}
}
