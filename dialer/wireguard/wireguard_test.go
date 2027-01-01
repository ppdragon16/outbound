package wireguard

import (
	"context"
	"encoding/base64"
	"net"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/protocol/direct"
	wgproto "github.com/daeuniverse/outbound/protocol/wireguard"
)

func TestParseAndExportWireGuardURL(t *testing.T) {
	cPriv, _ := wgproto.GeneratePrivateKey()
	sPriv, _ := wgproto.GeneratePrivateKey()
	sPub := wgproto.PublicKey(sPriv)

	// Standard WARP CSV reserved + unescaped base64 in query.
	link := "wireguard://" + url.QueryEscape(cPriv.Base64()) + "@162.159.192.1:2408" +
		"?address=172.16.0.2/32,2606:4700:110::2/128" +
		"&publickey=" + sPub.Base64() +
		"&reserved=12,34,56&mtu=1280&dns=1.1.1.1,2606:4700:4700::1111&keepalive=25#warp-cf"

	w, err := ParseWireGuardURL(link)
	if err != nil {
		t.Fatalf("ParseWireGuardURL: %v", err)
	}
	if w.Name != "warp-cf" || w.MTU != 1280 || len(w.LocalAddresses) != 2 || len(w.DNSServers) != 2 {
		t.Fatalf("unexpected parsed fields: %+v", w)
	}
	if w.Peers[0].Reserved != ([3]byte{12, 34, 56}) || w.Peers[0].PersistentKeepalive != 25*time.Second {
		t.Fatalf("unexpected peer: %+v", w.Peers[0])
	}

	// Round-trip via ExportToURL.
	exported := w.ExportToURL()
	w2, err := ParseWireGuardURL(exported)
	if err != nil {
		t.Fatalf("re-parse exported %q: %v", exported, err)
	}
	if w2.PrivateKey != cPriv || w2.Peers[0].PublicKey != sPub || w2.Peers[0].Reserved != ([3]byte{12, 34, 56}) {
		t.Fatalf("round-trip mismatch")
	}

	// Base64 & hex reserved formats.
	b64Res := base64.StdEncoding.EncodeToString([]byte{1, 2, 3})
	for _, rf := range []string{b64Res, "010203"} {
		l := "wg://" + url.QueryEscape(cPriv.Base64()) + "@127.0.0.1:51820?ip=10.0.0.2&public_key=" + url.QueryEscape(sPub.Base64()) + "&reserved=" + url.QueryEscape(rf)
		got, err := ParseWireGuardURL(l)
		if err != nil || got.Peers[0].Reserved != ([3]byte{1, 2, 3}) {
			t.Fatalf("reserved %q: got=%v err=%v", rf, got, err)
		}
	}

	// AmneziaWG URI.
	awgLink := "awg://" + url.QueryEscape(cPriv.Base64()) + "@127.0.0.1:51820" +
		"?address=10.0.0.2/32&pub=" + url.QueryEscape(sPub.Base64()) +
		"&jc=4&jmin=20&jmax=60&s1=24&s2=36&h1=100-199&h2=200-299&h3=300-399&h4=400-499&i1=" + url.QueryEscape("<b 0xdeadbeef><t>")
	awg, err := ParseWireGuardURL(awgLink)
	if err != nil {
		t.Fatalf("ParseWireGuardURL awg: %v", err)
	}
	if !awg.Amnezia.IsEnabled() || awg.Amnezia.Jc != 4 || awg.Amnezia.H1.Min != 100 {
		t.Fatalf("unexpected amnezia config: %+v", awg.Amnezia)
	}

	// Multi-peer JSON.
	peersJSON := `[{"endpoint":"127.0.0.1:51820","public_key":"` + sPub.Base64() + `","allowed_ips":["10.0.0.0/24"],"reserved":[7,8,9]}]`
	mpLink := "wireguard://?private_key=" + url.QueryEscape(cPriv.Base64()) +
		"&address=10.0.0.2/32&peers=" + url.QueryEscape(peersJSON)
	mp, err := ParseWireGuardURL(mpLink)
	if err != nil || len(mp.Peers) != 1 || mp.Peers[0].Reserved != ([3]byte{7, 8, 9}) {
		t.Fatalf("multi-peer parse failed: mp=%+v err=%v", mp, err)
	}

	// Invalid cases.
	for _, bad := range []string{
		"wireguard://badkey@127.0.0.1:51820?address=10.0.0.2/32&pub=" + url.QueryEscape(sPub.Base64()),
		"wireguard://" + url.QueryEscape(cPriv.Base64()) + "@127.0.0.1:51820?pub=" + url.QueryEscape(sPub.Base64()),
		"wireguard://" + url.QueryEscape(cPriv.Base64()) + "@127.0.0.1:99999?address=10.0.0.2/32&pub=" + url.QueryEscape(sPub.Base64()),
		"wireguard://" + url.QueryEscape(cPriv.Base64()) + "@127.0.0.1:51820?address=fd00::2/128&mtu=1000&pub=" + url.QueryEscape(sPub.Base64()),
		"awg://" + url.QueryEscape(cPriv.Base64()) + "@127.0.0.1:51820?address=10.0.0.2/32&jc=-1&s1=-5&pub=" + url.QueryEscape(sPub.Base64()),
	} {
		if _, err := ParseWireGuardURL(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}

	// Double-bracketed IPv6 JSON peer + 0x hex reserved + sub-second duration round-trip.
	pj := `[{"server":"[::1]","port":51820,"public_key":"` + sPub.Base64() + `","reserved":"0x010203"}]`
	mp6, err := ParseWireGuardURL("wireguard://?private_key=" + url.QueryEscape(cPriv.Base64()) +
		"&address=10.0.0.2/32&keepalive=1500ms&peers=" + url.QueryEscape(pj))
	if err != nil {
		t.Fatalf("double-bracketed IPv6 peer parse failed: %v", err)
	}
	if mp6.Peers[0].Endpoint != "[::1]:51820" || mp6.Peers[0].Reserved != ([3]byte{1, 2, 3}) {
		t.Fatalf("unexpected mp6 peer: %+v", mp6.Peers[0])
	}
}

func TestWireGuardFromLinkE2E(t *testing.T) {
	cPriv, _ := wgproto.GeneratePrivateKey()
	cPub := wgproto.PublicKey(cPriv)
	sPriv, _ := wgproto.GeneratePrivateKey()
	sPub := wgproto.PublicKey(sPriv)

	tmpPC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	srvAddr := tmpPC.LocalAddr().String()
	_ = tmpPC.Close()

	srvPC, err := net.ListenUDP("udp4", mustUDPAddr(t, srvAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer srvPC.Close()
	srvDev, err := wgproto.NewDevice(wgproto.Config{
		PrivateKey:     sPriv,
		LocalAddresses: []netip.Prefix{netip.MustParsePrefix("10.10.0.1/32")},
		MTU:            1408,
		Peers: []wgproto.PeerConfig{{
			PublicKey:  cPub,
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.10.0.2/32")},
		}},
	}, &preboundDialer{pc: srvPC})
	if err != nil {
		t.Fatal(err)
	}
	defer srvDev.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srvDev.Start(ctx); err != nil {
		t.Fatal(err)
	}

	ln, err := srvDev.Stack().ListenTCP(8080)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		sc, err := ln.Accept()
		if err != nil {
			return
		}
		defer sc.Close()
		buf := make([]byte, 128)
		n, _ := sc.Read(buf)
		_, _ = sc.Write(buf[:n])
	}()

	link := "wireguard://" + url.QueryEscape(cPriv.Base64()) + "@" + srvAddr +
		"?address=10.10.0.2/32&publickey=" + url.QueryEscape(sPub.Base64())
	ds, prop, err := dialer.NewFromLink(link)
	if err != nil || len(ds) != 1 || prop.Protocol != "wireguard" {
		t.Fatalf("NewFromLink: ds=%d prop=%+v err=%v", len(ds), prop, err)
	}
	d, err := ds[0].Dialer(nil, direct.Direct)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Disconnect()

	conn, err := d.DialContext(ctx, "tcp", "10.10.0.1:8080")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping-wg")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "ping-wg" {
		t.Fatalf("got %q err=%v", buf[:n], err)
	}
}

func mustUDPAddr(t *testing.T, addr string) *net.UDPAddr {
	t.Helper()
	ua, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	return ua
}

type preboundDialer struct{ pc *net.UDPConn }

func (p *preboundDialer) Alive() bool       { return true }
func (p *preboundDialer) Connect() error    { return nil }
func (p *preboundDialer) Disconnect() error { return nil }
func (p *preboundDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, nil
}
func (p *preboundDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return &direct.PacketConn{UDPConn: p.pc}, nil
}

func TestWireGuardURLHardening(t *testing.T) {
	cPriv, _ := wgproto.GeneratePrivateKey()
	sPriv, _ := wgproto.GeneratePrivateKey()
	sPub := wgproto.PublicKey(sPriv)
	var zeroKey wgproto.Key

	// ?keepalive=0 must be accepted.
	link := "wireguard://" + url.QueryEscape(cPriv.Base64()) + "@1.2.3.4:51820" +
		"?address=10.0.0.2/32&publickey=" + url.QueryEscape(sPub.Base64()) + "&keepalive=0"
	w, err := ParseWireGuardURL(link)
	if err != nil {
		t.Fatalf("expected keepalive=0 to succeed, got: %v", err)
	}
	if w.Peers[0].PersistentKeepalive != 0 {
		t.Fatalf("expected keepalive 0, got %v", w.Peers[0].PersistentKeepalive)
	}

	// Zero private key rejected.
	zeroPrivLink := "wireguard://" + url.QueryEscape(zeroKey.Base64()) + "@1.2.3.4:51820" +
		"?address=10.0.0.2/32&publickey=" + url.QueryEscape(sPub.Base64())
	if _, err := ParseWireGuardURL(zeroPrivLink); err == nil {
		t.Fatal("expected zero private key to be rejected")
	}

	// Low-order / zero public key rejected.
	zeroPubLink := "wireguard://" + url.QueryEscape(cPriv.Base64()) + "@1.2.3.4:51820" +
		"?address=10.0.0.2/32&publickey=" + url.QueryEscape(zeroKey.Base64())
	if _, err := ParseWireGuardURL(zeroPubLink); err == nil {
		t.Fatal("expected zero public key to be rejected")
	}
	var lowOrder wgproto.Key
	lowOrder[0] = 1
	lowOrderLink := "wireguard://" + url.QueryEscape(cPriv.Base64()) + "@1.2.3.4:51820" +
		"?address=10.0.0.2/32&publickey=" + url.QueryEscape(lowOrder.Base64())
	if _, err := ParseWireGuardURL(lowOrderLink); err == nil {
		t.Fatal("expected low-order public key to be rejected")
	}

	// Single empty-endpoint peer exports via peers= and round-trips cleanly.
	single := &WireGuard{
		Name:           "no-ep",
		Scheme:         "wireguard",
		PrivateKey:     cPriv,
		LocalAddresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
		Peers:          []wgproto.PeerConfig{{PublicKey: sPub}},
	}
	exported := single.ExportToURL()
	reparsed, err := ParseWireGuardURL(exported)
	if err != nil {
		t.Fatalf("round-trip empty-endpoint ExportToURL failed: %v (url=%s)", err, exported)
	}
	if len(reparsed.Peers) != 1 || reparsed.Peers[0].PublicKey != sPub || reparsed.Peers[0].Endpoint != "" {
		t.Fatalf("unexpected reparsed peers: %+v", reparsed.Peers)
	}
}
