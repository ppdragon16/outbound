package v2ray

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/internal/realitytest"
	proto "github.com/daeuniverse/outbound/pkg/gun_proto"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/gorilla/websocket"
	"golang.org/x/net/http2"
	ggrpc "google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type v2rGunEcho struct {
	proto.UnimplementedGunServiceServer
	hits atomic.Int32
}

func (s *v2rGunEcho) Tun(stream ggrpc.BidiStreamingServer[proto.Hunk, proto.Hunk]) error {
	s.hits.Add(1)
	for {
		h, err := stream.Recv()
		if err != nil {
			return nil
		}
		_ = stream.Send(&proto.Hunk{Data: h.Data})
	}
}

func TestVlessAndVmessRealityAcrossTransports(t *testing.T) {
	priv, pbk := realitytest.GenerateKeyPair(t)
	const sidHex = "a1b2c3d4"
	sidBytes, _ := hex.DecodeString(sidHex)
	var sid [8]byte
	copy(sid[:], sidBytes)

	// 1. Verify dialer builds cleanly for both VLESS and VMess across all transports with REALITY.
	for _, protoName := range []string{"vless", "vmess"} {
		for _, netType := range []string{"tcp", "grpc", "ws", "h2", "httpupgrade", "xhttp"} {
			t.Run("build_"+protoName+"_"+netType, func(t *testing.T) {
				v := &V2Ray{
					Protocol:  protoName,
					Add:       "127.0.0.1",
					Port:      "443",
					ID:        "11111111-1111-1111-1111-111111111111",
					Aid:       "0",
					Net:       netType,
					TLS:       "reality",
					SNI:       "reality.internal",
					Host:      "reality.internal",
					Path:      "/p",
					PublicKey: pbk,
					ShortId:   sidHex,
				}
				d, err := v.Dialer(&dialer.ExtraOption{
					TlsFragment:         true,
					TlsFragmentLength:   "10-20",
					TlsFragmentInterval: "1-2",
				}, direct.Direct)
				if err != nil {
					t.Fatalf("Dialer(%s, %s, reality) failed: %v", protoName, netType, err)
				}
				_ = d.Disconnect()
			})
		}
	}

	// 2. Verify legacy VMess share URL parses REALITY params.
	legacyBody := base64.StdEncoding.EncodeToString([]byte("auto:11111111-1111-1111-1111-111111111111@127.0.0.1:443"))
	vm, err := ParseVmessURL("vmess://" + legacyBody + "?obfs=ws&security=reality&sni=r.example&fp=chrome_133&pbk=" + pbk + "&sid=" + sidHex + "&alpn=http/1.1")
	if err != nil {
		t.Fatalf("ParseVmessURL legacy reality: %v", err)
	}
	if vm.TLS != "reality" || vm.PublicKey != pbk || vm.ShortId != sidHex || vm.SNI != "r.example" {
		t.Fatalf("unexpected parsed vmess reality fields: %+v", vm)
	}

	// 3. E2E: VLESS + REALITY + gRPC.
	t.Run("e2e_vless_reality_grpc", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		gunSrv := &v2rGunEcho{}
		srv := ggrpc.NewServer(ggrpc.Creds(insecure.NewCredentials()))
		proto.RegisterGunServiceServer(srv, gunSrv)
		go func() {
			_ = srv.Serve(&realitytest.Listener{Listener: ln, Priv: priv, ShortID: sid, ALPN: []string{"h2"}})
		}()
		defer srv.Stop()

		link := "vless://11111111-1111-1111-1111-111111111111@" + ln.Addr().String() + "?type=grpc&serviceName=GunService&security=reality&sni=reality.internal&fp=chrome_133&pbk=" + pbk + "&sid=" + sidHex
		v, err := ParseVlessURL(link)
		if err != nil {
			t.Fatal(err)
		}
		// Verify ExportToURL preserves grpc sni/fp/allowInsecure when security is omitted.
		vNoSec, _ := ParseVlessURL("vless://11111111-1111-1111-1111-111111111111@example.com:443?type=grpc&serviceName=svc&sni=s.example&fp=chrome_133&allowInsecure=1")
		exported := vNoSec.ExportToURL()
		if !strings.Contains(exported, "sni=s.example") || !strings.Contains(exported, "fp=chrome_133") || !strings.Contains(exported, "allowInsecure=1") {
			t.Fatalf("ExportToURL dropped grpc TLS fields: %s", exported)
		}

		d, err := v.Dialer(&dialer.ExtraOption{}, direct.Direct)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Disconnect()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := d.DialContext(ctx, "tcp", "example.com:443")
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("ping"))
		deadline := time.Now().Add(2 * time.Second)
		for gunSrv.hits.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if gunSrv.hits.Load() == 0 {
			t.Fatal("gRPC server did not observe REALITY tun stream")
		}
	})

	// 4. E2E: VMess + REALITY + WS handshake.
	t.Run("e2e_vmess_reality_ws", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		var wsHit atomic.Int32
		upgrader := websocket.Upgrader{}
		httpSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			wsHit.Add(1)
			defer c.Close()
			_, _, _ = c.ReadMessage()
		})}
		go func() {
			_ = httpSrv.Serve(&realitytest.Listener{Listener: ln, Priv: priv, ShortID: sid, ALPN: []string{"h2", "http/1.1"}})
		}()
		defer httpSrv.Close()

		host, port, _ := net.SplitHostPort(ln.Addr().String())
		rawJSON, _ := json.Marshal(map[string]any{
			"v":    "2",
			"add":  host,
			"port": port,
			"id":   "11111111-1111-1111-1111-111111111111",
			"aid":  "0",
			"net":  "ws",
			"tls":  "reality",
			"sni":  "reality.internal",
			"host": "reality.internal",
			"path": "/ws",
			"fp":   "chrome_133",
			"pbk":  pbk,
			"sid":  sidHex,
			// Intentionally omit alpn to verify ws+reality defaults to http/1.1.
		})
		v, err := ParseVmessURL("vmess://" + base64.RawStdEncoding.EncodeToString(rawJSON))
		if err != nil {
			t.Fatal(err)
		}
		d, err := v.Dialer(&dialer.ExtraOption{}, direct.Direct)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Disconnect()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := d.DialContext(ctx, "tcp", "example.com:443")
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("ws-data"))
		deadline := time.Now().Add(2 * time.Second)
		for wsHit.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if wsHit.Load() == 0 {
			t.Fatal("WS server did not observe REALITY upgrade")
		}
	})

	// 5. E2E: VLESS + REALITY + H2 handshake.
	t.Run("e2e_vless_reality_h2", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		var h2Hit atomic.Int32
		h2Srv := &http2.Server{}
		rl := &realitytest.Listener{Listener: ln, Priv: priv, ShortID: sid, ALPN: []string{"h2"}}
		go func() {
			for {
				c, err := rl.Accept()
				if err != nil {
					return
				}
				go h2Srv.ServeConn(c, &http2.ServeConnOpts{
					Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						h2Hit.Add(1)
						w.WriteHeader(http.StatusOK)
					}),
				})
			}
		}()

		host, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		v := &V2Ray{
			Protocol:    "vless",
			Add:         host,
			Port:        FlexibleString(strconv.Itoa(port)),
			ID:          "11111111-1111-1111-1111-111111111111",
			Net:         "h2",
			TLS:         "reality",
			SNI:         "reality.internal",
			Host:        "reality.internal",
			Path:        "/h2",
			Alpn:        "h2",
			Fingerprint: "chrome_133",
			PublicKey:   pbk,
			ShortId:     sidHex,
		}
		d, err := v.Dialer(&dialer.ExtraOption{}, direct.Direct)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Disconnect()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := d.DialContext(ctx, "tcp", "example.com:443")
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		defer conn.Close()
		if _, err := conn.Write([]byte("h2-data")); err != nil {
			t.Fatalf("conn.Write: %v", err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for h2Hit.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if h2Hit.Load() == 0 {
			t.Fatal("H2 server did not observe REALITY request")
		}
	})

	// 6. E2E: VLESS + REALITY + HTTPUpgrade handshake.
	t.Run("e2e_vless_reality_httpupgrade", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		var upHit atomic.Int32
		rl := &realitytest.Listener{Listener: ln, Priv: priv, ShortID: sid, ALPN: []string{"h2", "http/1.1"}}
		go func() {
			c, err := rl.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			br := bufio.NewReader(c)
			if _, err := http.ReadRequest(br); err != nil {
				return
			}
			upHit.Add(1)
			_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n")
			_, _ = io.Copy(io.Discard, br)
		}()

		// Intentionally omit alpn to verify httpupgrade+reality defaults to http/1.1.
		link := "vless://11111111-1111-1111-1111-111111111111@" + ln.Addr().String() + "?type=httpupgrade&path=%2Fup&host=reality.internal&security=reality&sni=reality.internal&fp=chrome_133&pbk=" + url.QueryEscape(pbk) + "&sid=" + sidHex
		v, err := ParseVlessURL(link)
		if err != nil {
			t.Fatal(err)
		}
		d, err := v.Dialer(&dialer.ExtraOption{}, direct.Direct)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Disconnect()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := d.DialContext(ctx, "tcp", "example.com:443")
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		defer conn.Close()
		if upHit.Load() != 1 {
			t.Fatalf("HTTPUpgrade server hit = %d, want 1", upHit.Load())
		}
	})
}
