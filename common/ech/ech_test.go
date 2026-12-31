package ech

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func makeTestECHConfigList(t *testing.T, configID byte, publicName string) (cfg []byte, list []byte, priv []byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.PublicKey().Bytes()

	var body []byte
	body = append(body, configID)
	body = binary.BigEndian.AppendUint16(body, 0x0020) // DHKEM(X25519, HKDF-SHA256)
	body = binary.BigEndian.AppendUint16(body, uint16(len(pub)))
	body = append(body, pub...)
	body = binary.BigEndian.AppendUint16(body, 4)      // cipher_suites length
	body = binary.BigEndian.AppendUint16(body, 0x0001) // HKDF-SHA256
	body = binary.BigEndian.AppendUint16(body, 0x0001) // AES-128-GCM
	body = append(body, 64)                            // maximum_name_length
	body = append(body, byte(len(publicName)))
	body = append(body, publicName...)
	body = binary.BigEndian.AppendUint16(body, 0) // extensions_len

	cfg = binary.BigEndian.AppendUint16(cfg, echVersionDraft13)
	cfg = binary.BigEndian.AppendUint16(cfg, uint16(len(body)))
	cfg = append(cfg, body...)

	list = binary.BigEndian.AppendUint16(list, uint16(len(cfg)))
	list = append(list, cfg...)
	return cfg, list, k.Bytes()
}

type httpsAnswer struct {
	prio   uint16
	target string
	ttl    uint32
	ech    []byte
}

func buildMockHTTPSResponse(req []byte, tc bool, rcode uint16, answers []httpsAnswer) []byte {
	id := binary.BigEndian.Uint16(req[0:2])
	// Find end of question section (1 question assumed).
	off, ok := skipDNSName(req, 12)
	if !ok || off+4 > len(req) {
		return nil
	}
	qEnd := off + 4

	flags := uint16(0x8180) | (rcode & 0x000F)
	if tc {
		flags |= 0x0200
	}
	var resp []byte
	resp = binary.BigEndian.AppendUint16(resp, id)
	resp = binary.BigEndian.AppendUint16(resp, flags)
	resp = binary.BigEndian.AppendUint16(resp, 1) // QDCOUNT
	resp = binary.BigEndian.AppendUint16(resp, uint16(len(answers)))
	resp = binary.BigEndian.AppendUint16(resp, 0) // NSCOUNT
	resp = binary.BigEndian.AppendUint16(resp, 0) // ARCOUNT
	resp = append(resp, req[12:qEnd]...)
	if len(answers) == 0 {
		return resp
	}
	for _, ans := range answers {
		// Pointer to QNAME at offset 12.
		resp = append(resp, 0xC0, 0x0C)
		resp = binary.BigEndian.AppendUint16(resp, dnsTypeHTTPS)
		resp = binary.BigEndian.AppendUint16(resp, dnsClassIN)
		resp = binary.BigEndian.AppendUint32(resp, ans.ttl)
		var rdata []byte
		rdata = binary.BigEndian.AppendUint16(rdata, ans.prio)
		if ans.target == "" || ans.target == "." {
			rdata = append(rdata, 0x00)
		} else {
			for start := 0; start < len(ans.target); {
				dot := bytes.IndexByte([]byte(ans.target[start:]), '.')
				var label string
				if dot < 0 {
					label = ans.target[start:]
					start = len(ans.target)
				} else {
					label = ans.target[start : start+dot]
					start += dot + 1
				}
				rdata = append(rdata, byte(len(label)))
				rdata = append(rdata, label...)
			}
			rdata = append(rdata, 0x00)
		}
		if len(ans.ech) > 0 {
			// Include a non-ECH SvcParam (key=1 alpn) before key=5 to exercise param skipping.
			rdata = binary.BigEndian.AppendUint16(rdata, 1)
			rdata = binary.BigEndian.AppendUint16(rdata, 3)
			rdata = append(rdata, 2, 'h', '2')
			rdata = binary.BigEndian.AppendUint16(rdata, svcbParamECH)
			rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(ans.ech)))
			rdata = append(rdata, ans.ech...)
		}
		resp = binary.BigEndian.AppendUint16(resp, uint16(len(rdata)))
		resp = append(resp, rdata...)
	}
	return resp
}

func TestDecodeAndValidateConfigList(t *testing.T) {
	_, list, _ := makeTestECHConfigList(t, 7, "public.example")

	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "ECH CONFIGS", Bytes: list})
	stdB64 := base64.StdEncoding.EncodeToString(list)
	rawStdB64 := base64.RawStdEncoding.EncodeToString(list)
	urlB64 := base64.URLEncoding.EncodeToString(list)
	rawURLB64 := base64.RawURLEncoding.EncodeToString(list)
	spacedB64 := stdB64[:12] + " \r\n\t " + stdB64[12:]

	for name, in := range map[string]string{
		"pem":     string(pemBytes),
		"std":     stdB64,
		"raw_std": rawStdB64,
		"url":     urlB64,
		"raw_url": rawURLB64,
		"with_ws": spacedB64,
	} {
		got, err := DecodeConfigList(in)
		if err != nil {
			t.Fatalf("%s: DecodeConfigList error: %v", name, err)
		}
		if !bytes.Equal(got, list) {
			t.Fatalf("%s: decoded bytes mismatch", name)
		}
	}

	// Unsupported version (0xfe0c) and malformed 0xfe0d contents must fail validation.
	badVer := append([]byte(nil), list...)
	binary.BigEndian.PutUint16(badVer[2:4], 0xfe0c)
	if err := ValidateConfigList(badVer); err == nil {
		t.Fatal("expected error for unsupported ECH version 0xfe0c")
	}
	// Corrupt 0xfe0d body (too short / garbage bytes).
	badContents := []byte{0, 10, 0xfe, 0x0d, 0, 6, 1, 2, 3, 4, 5, 6}
	if err := ValidateConfigList(badContents); err == nil {
		t.Fatal("expected error for malformed 0xfe0d ECHConfigContents")
	}
	// Unescaped '+' in URL query decoded to ' ' in standard base64 must still decode.
	if strings.Contains(stdB64, "+") {
		spaceForPlus := strings.ReplaceAll(stdB64, "+", " ")
		got, err := DecodeConfigList(spaceForPlus)
		if err != nil || !bytes.Equal(got, list) {
			t.Fatalf("DecodeConfigList with '+' decoded to ' ' failed: %v", err)
		}
	} else {
		// Deterministically craft a base64 config containing '+' (0x3e<<2 -> '+' byte pattern).
		plusB64 := strings.ReplaceAll(base64.StdEncoding.EncodeToString(list), "+", " ")
		if got, err := DecodeConfigList(plusB64); err != nil || !bytes.Equal(got, list) {
			t.Fatalf("DecodeConfigList failed: %v", err)
		}
	}

	// Truncated / empty / wrong PEM type must fail.
	for _, bad := range []string{
		"",
		"not-base64!!!",
		base64.StdEncoding.EncodeToString([]byte{0, 2, 0xfe, 0x0d}),
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: list})),
	} {
		if _, err := DecodeConfigList(bad); err == nil {
			t.Fatalf("expected error for invalid config %q", bad)
		}
	}
}

func TestParseQueryValueAndJSON(t *testing.T) {
	_, list, _ := makeTestECHConfigList(t, 1, "public.example")
	b64 := base64.StdEncoding.EncodeToString(list)

	// Boolean & empty values.
	for _, off := range []string{"", "0", "false", "OFF"} {
		o, err := ParseQueryValue(off)
		if err != nil || o.IsEnabled() {
			t.Fatalf("ParseQueryValue(%q) = (%+v, %v), want disabled", off, o, err)
		}
	}
	for _, on := range []string{"1", "true", "ON"} {
		o, err := ParseQueryValue(on)
		if err != nil || !o.IsEnabled() || o.Config != "" {
			t.Fatalf("ParseQueryValue(%q) = (%+v, %v), want enabled without config", on, o, err)
		}
	}

	// Xray syntax: <domain>+<dns> (and unescaped '+' decoded to ' ' by url.Query)
	xrayOpt, err := ParseQueryValue("cloudflare-ech.com+https://1.1.1.1/dns-query")
	if err != nil {
		t.Fatalf("ParseQueryValue xray: %v", err)
	}
	if !xrayOpt.Enabled || xrayOpt.QueryServerName != "cloudflare-ech.com" || xrayOpt.DNS != "https://1.1.1.1/dns-query" {
		t.Fatalf("unexpected xray opts: %+v", xrayOpt)
	}
	xraySpaceOpt, err := ParseQueryValue("cloudflare-ech.com https://1.1.1.1/dns-query")
	if err != nil || xraySpaceOpt != xrayOpt {
		t.Fatalf("ParseQueryValue unescaped '+' decoded as space = (%+v, %v), want %+v", xraySpaceOpt, err, xrayOpt)
	}
	if _, err := ParseQueryValue("+"); err == nil {
		t.Fatal("expected error for bare '+' query value")
	}
	if _, err := ParseQueryValue("cloudflare-ech.com+bad-dns"); err == nil {
		t.Fatal("expected error for invalid DNS in Xray syntax")
	}

	// Inline static config.
	staticOpt, err := ParseQueryValue(b64)
	if err != nil || !staticOpt.Enabled || staticOpt.Config != b64 {
		t.Fatalf("ParseQueryValue inline base64 = (%+v, %v)", staticOpt, err)
	}

	// JSON unmarshaling supports bool, string, and object forms.
	var jBool, jStr, jObj Options
	if err := json.Unmarshal([]byte(`true`), &jBool); err != nil || !jBool.Enabled {
		t.Fatalf("json bool: %+v %v", jBool, err)
	}
	if err := json.Unmarshal([]byte(`"cloudflare-ech.com+1.1.1.1:53"`), &jStr); err != nil || jStr.QueryServerName != "cloudflare-ech.com" || jStr.DNS != "1.1.1.1:53" {
		t.Fatalf("json string: %+v %v", jStr, err)
	}
	if err := json.Unmarshal([]byte(`{"enabled":true,"queryServerName":"example.com","dns":"https://dns.google/dns-query"}`), &jObj); err != nil || !jObj.Enabled || jObj.QueryServerName != "example.com" || jObj.DNS != "https://dns.google/dns-query" {
		t.Fatalf("json object: %+v %v", jObj, err)
	}
}

func TestValidateDNS(t *testing.T) {
	for _, valid := range []string{
		"",
		"https://1.1.1.1/dns-query",
		"https://dns.google/dns-query",
		"1.1.1.1:53",
		"[2606:4700:4700::1111]:53",
		"udp://8.8.8.8:53",
		"tcp://8.8.8.8:53",
		"1.1.1.1",
		"2606:4700:4700::1111",
	} {
		if err := ValidateDNS(valid); err != nil {
			t.Fatalf("ValidateDNS(%q) unexpected error: %v", valid, err)
		}
	}
	for _, invalid := range []string{
		"http://1.1.1.1/dns-query",
		"https://",
		"https://:443/dns-query",
		"udp://",
		"not-an-ip-or-hostport",
		":53",
		"1.1.1.1:",
	} {
		if err := ValidateDNS(invalid); err == nil {
			t.Fatalf("ValidateDNS(%q) expected error, got nil", invalid)
		}
	}
}

func TestDNSHTTPSUDPAndTCFallback(t *testing.T) {
	_, listLow, _ := makeTestECHConfigList(t, 1, "low-prio.example")
	_, listHigh, _ := makeTestECHConfigList(t, 2, "high-prio.example")

	// Start UDP mock DNS server returning AliasMode (prio=0), prio=20, prio=10.
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()

	var forceTC atomic.Bool
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := udpConn.ReadFrom(buf)
			if rerr != nil {
				return
			}
			resp := buildMockHTTPSResponse(buf[:n], forceTC.Load(), 0, []httpsAnswer{
				{prio: 0, target: "alias.example", ttl: 60},
				{prio: 20, target: ".", ttl: 120, ech: listLow},
				{prio: 10, target: ".", ttl: 180, ech: listHigh},
			})
			_, _ = udpConn.WriteTo(resp, addr)
		}
	}()

	// Case 1: Normal UDP HTTPS RR picks lowest non-zero SvcPriority (10).
	st, err := NewState(Options{Enabled: true, DNS: udpConn.LocalAddr().String()})
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.Resolve(context.Background(), "ech.example")
	if err != nil {
		t.Fatalf("UDP Resolve failed: %v", err)
	}
	if !bytes.Equal(got, listHigh) {
		t.Fatal("UDP Resolve did not select lowest SvcPriority HTTPS RR")
	}

	// Case 2: UDP TC=1 triggers TCP fallback on the same host:port.
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	port := tcpLn.Addr().(*net.TCPAddr).Port

	// Bind UDP on the exact same port as TCP so TC=1 fallback hits tcpLn.
	udpTC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Skipf("could not bind matching UDP port %d: %v", port, err)
	}
	defer udpTC.Close()

	var tcpHits atomic.Int32
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := udpTC.ReadFrom(buf)
			if rerr != nil {
				return
			}
			// Include a partial lower-priority answer alongside TC=1 to verify
			// TCP fallback still runs and retrieves the higher-priority record.
			resp := buildMockHTTPSResponse(buf[:n], true, 0, []httpsAnswer{
				{prio: 20, target: ".", ttl: 60, ech: listLow},
			})
			_, _ = udpTC.WriteTo(resp, addr)
		}
	}()
	go func() {
		for {
			c, aerr := tcpLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lbuf [2]byte
				if _, err := io.ReadFull(conn, lbuf[:]); err != nil {
					return
				}
				qlen := int(binary.BigEndian.Uint16(lbuf[:]))
				req := make([]byte, qlen)
				if _, err := io.ReadFull(conn, req); err != nil {
					return
				}
				tcpHits.Add(1)
				resp := buildMockHTTPSResponse(req, false, 0, []httpsAnswer{
					{prio: 1, target: ".", ttl: 90, ech: listHigh},
				})
				var out []byte
				out = binary.BigEndian.AppendUint16(out, uint16(len(resp)))
				out = append(out, resp...)
				_, _ = conn.Write(out)
			}(c)
		}
	}()

	stTC, err := NewState(Options{Enabled: true, DNS: tcpLn.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	gotTCP, err := stTC.Resolve(context.Background(), "big.example")
	if err != nil {
		t.Fatalf("UDP TC=1 -> TCP fallback failed: %v", err)
	}
	if !bytes.Equal(gotTCP, listHigh) || tcpHits.Load() != 1 {
		t.Fatalf("expected TCP fallback result (tcpHits=%d)", tcpHits.Load())
	}

	// RFC 9460 §2.2: compressed TargetName and out-of-order SvcParams must be rejected.
	compressedRdata := []byte{0, 1, 0xC0, 0x0C, 0, 5, 0, byte(len(listHigh))}
	compressedRdata = append(compressedRdata, listHigh...)
	if _, _, ok := extractSVCBECH(compressedRdata); ok {
		t.Fatal("extractSVCBECH must reject compressed TargetName (RFC 9460 §2.2)")
	}
	outOfOrderRdata := []byte{0, 1, 0x00, 0, 5, 0, byte(len(listHigh))}
	outOfOrderRdata = append(outOfOrderRdata, listHigh...)
	outOfOrderRdata = append(outOfOrderRdata, 0, 1, 0, 0) // key 1 after key 5
	if _, _, ok := extractSVCBECH(outOfOrderRdata); ok {
		t.Fatal("extractSVCBECH must reject non-increasing SvcParam keys")
	}
}

func TestDNSHTTPSDoH(t *testing.T) {
	_, list, _ := makeTestECHConfigList(t, 9, "doh.example")

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "bad doh request", http.StatusBadRequest)
			return
		}
		reqBody, err := io.ReadAll(r.Body)
		if err != nil || len(reqBody) < 12 {
			http.Error(w, "short body", http.StatusBadRequest)
			return
		}
		resp := buildMockHTTPSResponse(reqBody, false, 0, []httpsAnswer{
			{prio: 1, target: ".", ttl: 300, ech: list},
		})
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer srv.Close()

	oldHolder := defaultDialer.Load()
	defaultDialer.Store(&dialerHolder{
		fn:     oldHolder.fn,
		client: srv.Client(),
	})
	defer defaultDialer.Store(oldHolder)

	st, err := NewState(Options{Enabled: true, DNS: srv.URL + "/dns-query"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.Resolve(context.Background(), "secret.example")
	if err != nil {
		t.Fatalf("DoH Resolve failed: %v", err)
	}
	if !bytes.Equal(got, list) {
		t.Fatal("DoH Resolve returned wrong ECHConfigList")
	}
}

func TestStateSingleflightCacheUpdateAndAllocs(t *testing.T) {
	_, list1, _ := makeTestECHConfigList(t, 1, "one.example")
	_, list2, _ := makeTestECHConfigList(t, 2, "two.example")

	var queries atomic.Int32
	SetResolver(func(ctx context.Context, domain string) ([]byte, time.Duration, error) {
		queries.Add(1)
		time.Sleep(20 * time.Millisecond)
		return list1, 5 * time.Second, nil // below minCacheTTL -> clamped to 30s
	})
	defer SetResolver(nil)

	st, err := NewState(Options{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}

	// Reject IP literal when no queryServerName / static config is set.
	if _, err := st.Resolve(context.Background(), "1.1.1.1"); err == nil {
		t.Fatal("expected error querying DNS HTTPS for IP literal")
	}

	// Concurrent callers must coalesce via singleflight into 1 lookup.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, rerr := st.Resolve(context.Background(), "example.com")
			if rerr != nil {
				errs <- rerr
				return
			}
			if !bytes.Equal(got, list1) {
				errs <- errors.New("unexpected ECH list")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	if n := queries.Load(); n != 1 {
		t.Fatalf("expected 1 singleflight DNS query, got %d", n)
	}

	// Cached Resolve hot path must allocate 0 times.
	ctx := context.Background()
	allocs := testing.AllocsPerRun(100, func() {
		got, rerr := st.Resolve(ctx, "example.com")
		if rerr != nil || len(got) == 0 {
			t.Fatal("unexpected error in cached Resolve")
		}
	})
	if allocs != 0 {
		t.Fatalf("cached State.Resolve allocs = %.1f, want 0", allocs)
	}

	// DialRetry with nil state must allocate 0 times.
	nilAllocs := testing.AllocsPerRun(100, func() {
		v, derr := DialRetry(ctx, nil, "example.com", func(_ context.Context, _ []byte) (int, error) {
			return 42, nil
		})
		if derr != nil || v != 42 {
			t.Fatal("unexpected error in nil DialRetry")
		}
	})
	if nilAllocs != 0 {
		t.Fatalf("nil-state DialRetry allocs = %.1f, want 0", nilAllocs)
	}

	// Update caches server retry_configs and overrides previous value immediately.
	st.Update(list2)
	got, err := st.Resolve(ctx, "example.com")
	if err != nil || !bytes.Equal(got, list2) {
		t.Fatalf("expected updated retry config, err=%v", err)
	}

	// ExtractRetryConfigs handles stdlib *tls.ECHRejectionError.
	stdErr := &tls.ECHRejectionError{RetryConfigList: list2}
	if extracted, ok := ExtractRetryConfigs(stdErr); !ok || !bytes.Equal(extracted, list2) {
		t.Fatal("ExtractRetryConfigs failed for stdlib *tls.ECHRejectionError")
	}

	// HandleRejection rejects malformed/unsupported retry_configs (RFC 9849 §6.1.6).
	if _, ok := st.HandleRejection("example.com", &tls.ECHRejectionError{RetryConfigList: []byte{0, 4, 0xfe, 0x0c, 0, 0}}); ok {
		t.Fatal("HandleRejection must return false for unsupported retry_configs")
	}

	// ApplyUTLS / ApplyStdTLS must not disable ECH rejection verification on pinned configs.
	pinnedUTLS := &utls.Config{
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error { return nil },
	}
	ApplyUTLS(pinnedUTLS, list2)
	if pinnedUTLS.EncryptedClientHelloRejectionVerify != nil {
		t.Fatal("ApplyUTLS must not bypass rejection verification when VerifyPeerCertificate is set")
	}
	pinnedStd := &tls.Config{
		InsecureSkipVerify:    true,
		VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error { return nil },
	}
	ApplyStdTLS(pinnedStd, list2)
	if pinnedStd.EncryptedClientHelloRejectionVerify != nil {
		t.Fatal("ApplyStdTLS must not bypass rejection verification when VerifyPeerCertificate is set")
	}

	// Custom resolver returning malformed data must fail Resolve and not be cached.
	SetResolver(func(context.Context, string) ([]byte, time.Duration, error) {
		return []byte{0, 2, 0, 0}, time.Minute, nil
	})
	stBad, err := NewState(Options{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stBad.Resolve(ctx, "bad.example"); err == nil {
		t.Fatal("Resolve must reject malformed custom resolver output")
	}
}

func TestECHPerDomainCacheAndDNSCancel(t *testing.T) {
	_, listA, _ := makeTestECHConfigList(t, 0x01, "a.example")
	_, listB, _ := makeTestECHConfigList(t, 0x02, "b.example")

	SetResolver(func(_ context.Context, domain string) ([]byte, time.Duration, error) {
		if domain == "a.example" {
			return listA, time.Minute, nil
		}
		return listB, time.Minute, nil
	})
	defer SetResolver(nil)

	st, err := NewState(Options{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	gotA, err := st.Resolve(ctx, "a.example")
	if err != nil || !bytes.Equal(gotA, listA) {
		t.Fatalf("resolve a.example err=%v mismatch", err)
	}
	gotB, err := st.Resolve(ctx, "b.example")
	if err != nil || !bytes.Equal(gotB, listB) {
		t.Fatalf("resolve b.example err=%v mismatch", err)
	}
	// HandleRejection for a.example must not overwrite b.example.
	if _, ok := st.HandleRejection("a.example", &tls.ECHRejectionError{RetryConfigList: listB}); !ok {
		t.Fatal("HandleRejection should accept valid retry config")
	}
	// Switch resolver to fail to verify cache isolation.
	SetResolver(func(context.Context, string) ([]byte, time.Duration, error) {
		return nil, 0, errors.New("resolver should not be called")
	})
	if gotA2, err := st.Resolve(ctx, "a.example"); err != nil || !bytes.Equal(gotA2, listB) {
		t.Fatalf("expected updated a.example, err=%v", err)
	}
	// b.example must still be cached with listB; update a.example to listA and check b stays listB.
	if _, ok := st.HandleRejection("a.example", &tls.ECHRejectionError{RetryConfigList: listA}); !ok {
		t.Fatal("HandleRejection should accept listA")
	}
	if gotB2, err := st.Resolve(ctx, "b.example"); err != nil || !bytes.Equal(gotB2, listB) {
		t.Fatalf("b.example cache poisoned by a.example rejection: err=%v", err)
	}

	// Cache is bounded at maxECHCacheEntries.
	SetResolver(func(context.Context, string) ([]byte, time.Duration, error) {
		return listA, time.Minute, nil
	})
	stCap, err := NewState(Options{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	for i := range maxECHCacheEntries + 10 {
		if _, err := stCap.Resolve(ctx, "d"+string(rune('a'+(i%26)))+string(rune('0'+(i/26)))+".example"); err != nil {
			t.Fatal(err)
		}
	}
	stCap.mu.RLock()
	cacheLen := len(stCap.cache)
	stCap.mu.RUnlock()
	if cacheLen > maxECHCacheEntries {
		t.Fatalf("ECH cache exceeded cap: %d > %d", cacheLen, maxECHCacheEntries)
	}

	// queryHTTPSUDP / queryHTTPSTCP return promptly when ctx is already canceled.
	oldHolder := defaultDialer.Load()
	defaultDialer.Store(&dialerHolder{
		fn: func(context.Context, string, string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			t.Cleanup(func() { _ = c2.Close() })
			return c1, nil
		},
		client: oldHolder.client,
	})
	defer defaultDialer.Store(oldHolder)
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, err := queryHTTPSUDP(cctx, "example.com", "1.1.1.1:53"); !errors.Is(err, context.Canceled) {
		t.Fatalf("queryHTTPSUDP canceled ctx err=%v, want context.Canceled", err)
	}
	if _, _, err := queryHTTPSTCP(cctx, "example.com", "1.1.1.1:53"); !errors.Is(err, context.Canceled) {
		t.Fatalf("queryHTTPSTCP canceled ctx err=%v, want context.Canceled", err)
	}
}
