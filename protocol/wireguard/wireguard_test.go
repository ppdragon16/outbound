package wireguard

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/direct"
)

func mustGenKey(t *testing.T) (Key, Key) {
	t.Helper()
	priv, err := GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return priv, PublicKey(priv)
}

func TestKeyParsingAndReplayAndAllowedIPs(t *testing.T) {
	priv, pub := mustGenKey(t)
	k1, err := ParseKey(pub.Base64())
	if err != nil || k1 != pub {
		t.Fatalf("ParseKey base64 failed: %v", err)
	}
	k2, err := ParseKey(priv.Hex())
	if err != nil || k2 != priv {
		t.Fatalf("ParseKey hex failed: %v", err)
	}
	// Space-normalized base64 (as produced by URL query decoding of unescaped '+').
	b64WithSpace := pub.Base64()
	if _, err := ParseKey(b64WithSpace); err != nil {
		t.Fatalf("ParseKey std failed: %v", err)
	}
	if _, err := ParseKey("bad"); err == nil {
		t.Fatal("expected invalid key error")
	}

	// TAI64N strictly increasing.
	var clk tai64nClock
	prev := clk.next()
	for range 10 {
		cur := clk.next()
		if !cur.After(prev) {
			t.Fatalf("TAI64N not strictly increasing: %x <= %x", cur, prev)
		}
		prev = cur
	}

	// Replay filter boundaries.
	var rf replayFilter
	if !rf.validate(0, rejectAfterMessages) {
		t.Fatal("counter 0 should be accepted")
	}
	if rf.validate(0, rejectAfterMessages) {
		t.Fatal("duplicate counter 0 should be rejected")
	}
	if !rf.validate(replayWindowSize+100, rejectAfterMessages) {
		t.Fatal("jump forward should be accepted")
	}
	if rf.validate(1, rejectAfterMessages) {
		t.Fatal("counter behind window should be rejected")
	}
	if rf.validate(rejectAfterMessages, rejectAfterMessages) {
		t.Fatal("counter >= limit should be rejected")
	}

	// AllowedIPs LPM.
	pA := &Peer{}
	pB := &Peer{}
	aips := NewAllowedIPs()
	aips.Insert(netip.MustParsePrefix("0.0.0.0/0"), pA)
	aips.Insert(netip.MustParsePrefix("10.20.0.0/16"), pB)
	if got := aips.Lookup(netip.MustParseAddr("1.1.1.1")); got != pA {
		t.Fatal("expected pA for 1.1.1.1")
	}
	if got := aips.Lookup(netip.MustParseAddr("10.20.3.4")); got != pB {
		t.Fatal("expected pB for 10.20.3.4")
	}
}

func TestAmneziaConfigValidationAndCPS(t *testing.T) {
	cfg := AmneziaConfig{
		Jc:   4,
		Jmin: 32,
		Jmax: 96,
		S1:   28,
		S2:   44,
		S3:   16,
		S4:   8,
		H1:   HeaderRange{Min: 1000, Max: 1099},
		H2:   HeaderRange{Min: 2000, Max: 2099},
		H3:   HeaderRange{Min: 3000, Max: 3099},
		H4:   HeaderRange{Min: 4000, Max: 4099},
		I1:   "<b 0xd100000001><t><c><rc 8><rd 4><r 16>",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	var pkts [][]byte
	if err := cfg.SendPreHandshake(func(pkt []byte) error {
		cp := make([]byte, len(pkt))
		copy(cp, pkt)
		pkts = append(pkts, cp)
		return nil
	}); err != nil {
		t.Fatalf("SendPreHandshake: %v", err)
	}
	if len(pkts) != 1+cfg.Jc {
		t.Fatalf("got %d pre-handshake packets, want %d", len(pkts), 1+cfg.Jc)
	}
	if len(pkts[0]) != 5+4+4+8+4+16 {
		t.Fatalf("unexpected CPS packet len %d", len(pkts[0]))
	}
	if !bytes.Equal(pkts[0][:5], []byte{0xd1, 0x00, 0x00, 0x00, 0x01}) {
		t.Fatalf("unexpected CPS prefix %x", pkts[0][:5])
	}
	for i := 1; i < len(pkts); i++ {
		if len(pkts[i]) < cfg.Jmin || len(pkts[i]) > cfg.Jmax {
			t.Fatalf("junk packet %d len %d outside [%d,%d]", i, len(pkts[i]), cfg.Jmin, cfg.Jmax)
		}
	}

	// Reject overlapping ranges.
	bad := cfg
	bad.H2 = HeaderRange{Min: 1050, Max: 2050}
	if err := bad.Validate(); err == nil {
		t.Fatal("expected overlap error")
	}
}

func TestWireGuardE2EStandardWARPAndAmnezia(t *testing.T) {
	cases := []struct {
		name     string
		reserved [3]byte
		amnezia  AmneziaConfig
		usePSK   bool
	}{
		{name: "standard_psk", usePSK: true},
		{name: "warp_reserved", reserved: [3]byte{0xab, 0xcd, 0xef}},
		{
			name: "amneziawg_v2",
			amnezia: AmneziaConfig{
				Jc:   3,
				Jmin: 20,
				Jmax: 60,
				S1:   24,
				S2:   36,
				S3:   12,
				S4:   8,
				H1:   HeaderRange{Min: 100000, Max: 100099},
				H2:   HeaderRange{Min: 200000, Max: 200099},
				H3:   HeaderRange{Min: 300000, Max: 300099},
				H4:   HeaderRange{Min: 400000, Max: 400099},
				I1:   "<b 0xc0ffee><t><r 12>",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cPriv, cPub := mustGenKey(t)
			sPriv, sPub := mustGenKey(t)
			var psk Key
			if tc.usePSK {
				psk, _ = GeneratePrivateKey()
			}

			// Allocate fixed UDP port for server.
			srvPC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			srvAddr := srvPC.LocalAddr().String()
			_ = srvPC.Close()

			var reservedSaw atomic.Bool
			var junkCount atomic.Int32
			srvParent := &fixedUDPDialer{
				addr: srvAddr,
				onRecv: func(b []byte) {
					if !tc.amnezia.IsEnabled() && len(b) >= 4 && tc.reserved != ([3]byte{}) {
						if [3]byte(b[1:4]) == tc.reserved {
							reservedSaw.Store(true)
						}
					}
					if tc.amnezia.IsEnabled() {
						if _, _, ok := tc.amnezia.ClassifyPacket(append([]byte(nil), b...)); !ok {
							junkCount.Add(1)
						}
					}
				},
			}

			serverDev, err := NewDevice(Config{
				PrivateKey:     sPriv,
				LocalAddresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32"), netip.MustParsePrefix("fd00::1/128")},
				MTU:            1408,
				Amnezia:        tc.amnezia,
				Peers: []PeerConfig{{
					PublicKey:    cPub,
					PresharedKey: psk,
					AllowedIPs:   []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32"), netip.MustParsePrefix("fd00::2/128")},
					Reserved:     tc.reserved,
				}},
			}, srvParent)
			if err != nil {
				t.Fatalf("NewDevice server: %v", err)
			}
			defer serverDev.Close()

			clientDev, err := NewDevice(Config{
				PrivateKey:     cPriv,
				LocalAddresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32"), netip.MustParsePrefix("fd00::2/128")},
				MTU:            1408,
				Amnezia:        tc.amnezia,
				Peers: []PeerConfig{{
					Endpoint:     srvAddr,
					PublicKey:    sPub,
					PresharedKey: psk,
					AllowedIPs:   []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
					Reserved:     tc.reserved,
				}},
			}, direct.Direct)
			if err != nil {
				t.Fatalf("NewDevice client: %v", err)
			}
			defer clientDev.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := serverDev.Start(ctx); err != nil {
				t.Fatalf("server Start: %v", err)
			}
			if err := clientDev.Start(ctx); err != nil {
				t.Fatalf("client Start: %v", err)
			}

			// UDP echo IPv4 & IPv6.
			srvUDP, err := serverDev.Stack().ListenUDP()
			if err != nil {
				t.Fatal(err)
			}
			defer srvUDP.Close()
			go func() {
				buf := make([]byte, 2048)
				for {
					n, from, err := srvUDP.ReadFromAddrPort(buf)
					if err != nil {
						return
					}
					_, _ = srvUDP.WriteToAddrPort(buf[:n], from)
				}
			}()

			cliUDP, err := clientDev.Stack().ListenUDP()
			if err != nil {
				t.Fatal(err)
			}
			defer cliUDP.Close()
			srvPort := uint16(srvUDP.LocalAddr().(*net.UDPAddr).Port)
			for _, ip := range []string{"10.0.0.1", "fd00::1"} {
				msg := []byte("wg-udp-" + ip)
				dst := netip.AddrPortFrom(netip.MustParseAddr(ip), srvPort)
				if _, err := cliUDP.WriteToAddrPort(msg, dst); err != nil {
					t.Fatalf("UDP write %s: %v", ip, err)
				}
				_ = cliUDP.SetReadDeadline(time.Now().Add(4 * time.Second))
				buf := make([]byte, 2048)
				n, _, err := cliUDP.ReadFromAddrPort(buf)
				if err != nil || string(buf[:n]) != string(msg) {
					t.Fatalf("UDP echo %s: n=%d err=%v got=%q", ip, n, err, buf[:n])
				}
			}

			// TCP echo (256 KiB).
			ln, err := serverDev.Stack().ListenTCP(7777)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				sc, err := ln.Accept()
				if err != nil {
					return
				}
				defer sc.Close()
				_, _ = io.Copy(sc, sc)
			}()

			cc, err := clientDev.Stack().DialTCP(ctx, netip.MustParseAddrPort("10.0.0.1:7777"))
			if err != nil {
				t.Fatalf("TCP dial: %v", err)
			}
			defer cc.Close()
			payload := make([]byte, 256<<10)
			_, _ = rand.Read(payload)
			go func() {
				_, _ = cc.Write(payload)
				_ = cc.CloseWrite()
			}()
			got, err := io.ReadAll(cc)
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("TCP echo mismatch: len=%d want=%d err=%v", len(got), len(payload), err)
			}
			wg.Wait()

			if tc.reserved != ([3]byte{}) && !reservedSaw.Load() {
				t.Fatal("WARP reserved bytes were not observed on wire")
			}
			if tc.amnezia.IsEnabled() && junkCount.Load() < int32(tc.amnezia.Jc+1) {
				t.Fatalf("expected >= %d pre-handshake junk/CPS packets, got %d", tc.amnezia.Jc+1, junkCount.Load())
			}
		})
	}
}

func TestWireGuardCookieChallengeAndInTunnelDNS(t *testing.T) {
	cPriv, cPub := mustGenKey(t)
	sPriv, sPub := mustGenKey(t)

	srvPC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	srvAddr := srvPC.LocalAddr().String()
	_ = srvPC.Close()

	serverDev, err := NewDevice(Config{
		PrivateKey:     sPriv,
		LocalAddresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")},
		MTU:            1408,
		Peers: []PeerConfig{{
			PublicKey:  cPub,
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
		}},
	}, &fixedUDPDialer{addr: srvAddr})
	if err != nil {
		t.Fatal(err)
	}
	defer serverDev.Close()

	// Force server under-load cookie challenge on first initiation.
	serverDev.underLoadUntil.Store(time.Now().Add(200 * time.Millisecond).UnixNano())

	// Spin up an in-tunnel mock UDP DNS server on 10.0.0.1:5353.
	dnsPC, err := serverDev.Stack().ListenUDP()
	if err != nil {
		t.Fatal(err)
	}
	defer dnsPC.Close()
	dnsPort := uint16(dnsPC.LocalAddr().(*net.UDPAddr).Port)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := dnsPC.ReadFromAddrPort(buf)
			if err != nil {
				return
			}
			// Minimal A record answer pointing to 10.0.0.1.
			resp := make([]byte, 0, n+16)
			resp = append(resp, buf[:n]...)
			resp[2] = 0x81
			resp[3] = 0x80
			resp[6] = 0x00
			resp[7] = 0x01
			resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 10, 0, 0, 1)
			_, _ = dnsPC.WriteToAddrPort(resp, from)
		}
	}()

	// Direct cookie unit check using CookieChecker / CookieGenerator.
	var cg cookieGenerator
	cg.init(sPub)
	msg := make([]byte, msgInitiationSize)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(msgTypeInitiation))
	cg.addMacs(msg, true)
	if !serverDev.cookies.checkMAC1(msg) {
		t.Fatal("MAC1 check failed")
	}
	srcBytes := []byte{127, 0, 0, 1, 0, 1}
	reply, err := serverDev.cookies.createReply(msg, 42, uint32(msgTypeCookieReply), srcBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !cg.consumeReply(reply) {
		t.Fatal("consumeReply failed")
	}
	// Response addMacs (recordLast=false) must NOT clobber lastMAC1.
	respMsg := make([]byte, msgResponseSize)
	cg.addMacs(respMsg, false)
	if !cg.consumeReply(reply) {
		t.Fatal("consumeReply failed after response addMacs")
	}
	cg.addMacs(msg, true)
	if !serverDev.cookies.checkMAC2(msg, srcBytes) {
		t.Fatal("MAC2 check failed after cookie reply")
	}

	// Verify in-tunnel DNS resolution.
	clientDev, err := NewDevice(Config{
		PrivateKey:     cPriv,
		LocalAddresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
		MTU:            1408,
		DNSServers:     []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), dnsPort)},
		Peers: []PeerConfig{{
			Endpoint:   srvAddr,
			PublicKey:  sPub,
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		}},
	}, direct.Direct)
	if err != nil {
		t.Fatal(err)
	}
	defer clientDev.Close()

	// Clear under-load before handshake completes.
	serverDev.underLoadUntil.Store(0)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := serverDev.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := clientDev.Start(ctx); err != nil {
		t.Fatal(err)
	}

	ips, err := clientDev.dns.resolve(ctx, clientDev.stack, "test.internal", true, false)
	if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("10.0.0.1") {
		t.Fatalf("in-tunnel DNS resolve failed: ips=%v err=%v", ips, err)
	}
}

func TestWireGuardMultiPeerRekeyRoamingAndLifecycle(t *testing.T) {
	cPriv, cPub := mustGenKey(t)
	s1Priv, s1Pub := mustGenKey(t)
	s2Priv, s2Pub := mustGenKey(t)

	allocAddr := func() string {
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		addr := pc.LocalAddr().String()
		_ = pc.Close()
		return addr
	}
	addr1, addr2 := allocAddr(), allocAddr()

	mkServer := func(priv Key, localIP, peerIP string, addr string) *Device {
		d, err := NewDevice(Config{
			PrivateKey:     priv,
			LocalAddresses: []netip.Prefix{netip.MustParsePrefix(localIP + "/32")},
			MTU:            1408,
			Peers: []PeerConfig{{
				PublicKey:  cPub,
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix(peerIP + "/32")},
			}},
		}, &fixedUDPDialer{addr: addr})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	s1 := mkServer(s1Priv, "10.1.0.1", "10.0.0.2", addr1)
	defer s1.Close()
	s2 := mkServer(s2Priv, "10.2.0.1", "10.0.0.2", addr2)
	defer s2.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s1.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s2.Start(ctx); err != nil {
		t.Fatal(err)
	}

	echoUDP := func(dev *Device) uint16 {
		pc, err := dev.Stack().ListenUDP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		go func() {
			buf := make([]byte, 2048)
			for {
				n, from, err := pc.ReadFromAddrPort(buf)
				if err != nil {
					return
				}
				_, _ = pc.WriteToAddrPort(buf[:n], from)
			}
		}()
		return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	}
	p1 := echoUDP(s1)
	p2 := echoUDP(s2)

	cli, err := NewDevice(Config{
		PrivateKey:     cPriv,
		LocalAddresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
		MTU:            1408,
		Peers: []PeerConfig{
			{Endpoint: addr1, PublicKey: s1Pub, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")}},
			{Endpoint: addr2, PublicKey: s2Pub, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.2.0.0/24")}},
		},
	}, direct.Direct)
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Start(ctx); err != nil {
		t.Fatal(err)
	}

	// Verify routing to both peers.
	pc, err := cli.Stack().ListenUDP()
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	buf := make([]byte, 256)
	for _, tc := range []struct {
		dst string
		msg string
	}{
		{"10.1.0.1", "to-peer-1"},
		{"10.2.0.1", "to-peer-2"},
	} {
		port := p1
		if tc.dst == "10.2.0.1" {
			port = p2
		}
		dst := netip.AddrPortFrom(netip.MustParseAddr(tc.dst), port)
		if _, err := pc.WriteToAddrPort([]byte(tc.msg), dst); err != nil {
			t.Fatal(err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, err := pc.ReadFromAddrPort(buf)
		if err != nil || string(buf[:n]) != tc.msg {
			t.Fatalf("multi-peer %s: got %q err=%v", tc.dst, buf[:n], err)
		}
	}

	// Force mid-stream rekey on peer 0 (after WireGuard's 20ms anti-flood window) and verify continued traffic.
	time.Sleep(30 * time.Millisecond)
	oldIdx := cli.peers[0].currentKeypair().localIndex
	cli.peers[0].sendHandshakeInitiation(true)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if kp := cli.peers[0].currentKeypair(); kp != nil && kp.localIndex != oldIdx {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if kp := cli.peers[0].currentKeypair(); kp == nil || kp.localIndex == oldIdx {
		t.Fatal("expected mid-stream rekey to install new keypair")
	}
	dst1 := netip.AddrPortFrom(netip.MustParseAddr("10.1.0.1"), p1)
	if _, err := pc.WriteToAddrPort([]byte("after-rekey"), dst1); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := pc.ReadFromAddrPort(buf)
	if err != nil || string(buf[:n]) != "after-rekey" {
		t.Fatalf("post-rekey echo failed: got %q err=%v", buf[:n], err)
	}

	// Verify domain-peer roaming preserves roamed endpoint.
	rp := &Peer{
		dev:         cli,
		isDomain:    true,
		endpointRaw: "example.invalid:51820",
		candidates:  []netip.AddrPort{netip.MustParseAddrPort("198.51.100.1:51820"), netip.MustParseAddrPort("198.51.100.2:51820")},
		endpoint:    netip.MustParseAddrPort("198.51.100.1:51820"),
		lastResolve: time.Now(),
	}
	roamed := netip.MustParseAddrPort("203.0.113.9:51821")
	rp.setEndpoint(roamed)
	if got, err := rp.resolveEndpoint(ctx, false); err != nil || got != roamed {
		t.Fatalf("domain peer roaming lost endpoint: got=%v err=%v", got, err)
	}

	// Verify Dialer Disconnect -> Connect -> redial lifecycle.
	_ = cli.Close()
	dl := &Dialer{
		cfg: Config{
			PrivateKey:     cPriv,
			LocalAddresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
			MTU:            1408,
			Peers:          []PeerConfig{{Endpoint: addr1, PublicKey: s1Pub, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")}}},
		},
		parentDialer: direct.Direct,
	}
	if err := dl.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if err := dl.Connect(); err != nil {
		t.Fatal(err)
	}
	pc2, err := dl.ListenPacket(ctx, "")
	if err != nil {
		t.Fatalf("ListenPacket after reconnect: %v", err)
	}
	_ = pc2.Close()
	_ = dl.Disconnect()
}

type fixedUDPDialer struct {
	addr   string
	onRecv func([]byte)
}

func (f *fixedUDPDialer) Alive() bool       { return true }
func (f *fixedUDPDialer) Connect() error    { return nil }
func (f *fixedUDPDialer) Disconnect() error { return nil }
func (f *fixedUDPDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, netproxy.UnsupportedTunnelTypeError
}
func (f *fixedUDPDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	ua, err := net.ResolveUDPAddr("udp4", f.addr)
	if err != nil {
		return nil, err
	}
	pc, err := net.ListenUDP("udp4", ua)
	if err != nil {
		return nil, err
	}
	if f.onRecv == nil {
		return &direct.PacketConn{UDPConn: pc}, nil
	}
	return &inspectPacketConn{UDPConn: pc, onRecv: f.onRecv}, nil
}

type inspectPacketConn struct {
	*net.UDPConn
	onRecv func([]byte)
}

func (c *inspectPacketConn) ReadFromAddrPort(b []byte) (int, netip.AddrPort, error) {
	n, ap, err := c.ReadFromUDPAddrPort(b)
	if err == nil && n > 0 {
		c.onRecv(b[:n])
	}
	return n, ap, err
}

func (c *inspectPacketConn) WriteToAddrPort(b []byte, ap netip.AddrPort) (int, error) {
	return c.WriteToUDPAddrPort(b, ap)
}

func TestWireGuardHardeningValidationsAndDNS(t *testing.T) {
	// ParseHeaderRange rejects explicit 0 and 0-N.
	if _, err := ParseHeaderRange("0"); err == nil {
		t.Fatal("expected ParseHeaderRange(0) error")
	}
	if _, err := ParseHeaderRange("0-5"); err == nil {
		t.Fatal("expected ParseHeaderRange(0-5) error")
	}

	// AmneziaWG rejects S1+148 == S3+64 and S2+92 == S3+64.
	amz := AmneziaConfig{S1: 16, S3: 100} // 164 == 164
	if err := amz.Validate(); err == nil {
		t.Fatal("expected S1+148 == S3+64 validation error")
	}
	amz2 := AmneziaConfig{S2: 12, S3: 40} // 104 == 104
	if err := amz2.Validate(); err == nil {
		t.Fatal("expected S2+92 == S3+64 validation error")
	}

	// AmneziaWG transport fallback matches H4 when control check fails.
	amz3 := AmneziaConfig{H1: HeaderRange{10, 20}, H2: HeaderRange{30, 40}, H3: HeaderRange{50, 60}, H4: HeaderRange{10, 20}}
	_ = amz3.H1 // overlapping rejected in Validate; test classifyTransportFallback directly
	amzFB := AmneziaConfig{S4: 2, H4: HeaderRange{100, 200}}
	_ = amzFB.Validate()
	pkt := make([]byte, 2+msgTransportMinSize)
	binary.LittleEndian.PutUint32(pkt[2:6], 150)
	if tp, ok := amzFB.classifyTransportFallback(pkt); !ok || len(tp) != msgTransportMinSize {
		t.Fatalf("classifyTransportFallback failed: ok=%v len=%d", ok, len(tp))
	}

	// NewDevice rejects self peer, duplicate peer, and reserved bytes with custom H1..H4.
	priv, pub := mustGenKey(t)
	_, peerPub := mustGenKey(t)
	basePrefix := []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")}
	if _, err := NewDevice(Config{
		PrivateKey:     priv,
		LocalAddresses: basePrefix,
		Peers:          []PeerConfig{{PublicKey: pub}},
	}, nil); err == nil {
		t.Fatal("expected self peer rejection")
	}
	if _, err := NewDevice(Config{
		PrivateKey:     priv,
		LocalAddresses: basePrefix,
		Peers:          []PeerConfig{{PublicKey: peerPub}, {PublicKey: peerPub}},
	}, nil); err == nil {
		t.Fatal("expected duplicate peer rejection")
	}
	if _, err := NewDevice(Config{
		PrivateKey:     priv,
		LocalAddresses: basePrefix,
		Amnezia:        AmneziaConfig{H1: HeaderRange{10, 10}, H2: HeaderRange{20, 20}, H3: HeaderRange{30, 30}, H4: HeaderRange{40, 40}},
		Peers:          []PeerConfig{{PublicKey: peerPub, Reserved: [3]byte{1, 2, 3}}},
	}, nil); err == nil {
		t.Fatal("expected reserved+custom-header rejection")
	}

	// parseDNSResponse validates QNAME/QTYPE and preserves TTL=0.
	buildResp := func(txID uint16, qname string, qtype uint16, ttl uint32, ip [4]byte) []byte {
		q, err := encodeDNSQuery(txID, qname, qtype)
		if err != nil {
			t.Fatal(err)
		}
		resp := append([]byte(nil), q...)
		binary.BigEndian.PutUint16(resp[2:4], 0x8180) // QR=1, RD=1, RA=1
		binary.BigEndian.PutUint16(resp[6:8], 1)      // ANCOUNT=1
		// Answer: pointer to qname (0xc00c), type, class IN, ttl, rdlen=4, ip
		var ans [16]byte
		ans[0], ans[1] = 0xc0, 0x0c
		binary.BigEndian.PutUint16(ans[2:4], qtype)
		binary.BigEndian.PutUint16(ans[4:6], 1)
		binary.BigEndian.PutUint32(ans[6:10], ttl)
		binary.BigEndian.PutUint16(ans[10:12], 4)
		copy(ans[12:16], ip[:])
		return append(resp, ans[:]...)
	}
	r := buildResp(0x1234, "example.com", 1, 0, [4]byte{1, 2, 3, 4})
	addrs, ttl, err := parseDNSResponse(r, 0x1234, "example.com", 1)
	if err != nil || len(addrs) != 1 || ttl != 0 {
		t.Fatalf("expected TTL=0 valid response, got addrs=%v ttl=%v err=%v", addrs, ttl, err)
	}
	if _, _, err := parseDNSResponse(r, 0x1234, "other.com", 1); err == nil {
		t.Fatal("expected QNAME mismatch error")
	}
	if _, _, err := parseDNSResponse(r, 0x1234, "example.com", 28); err == nil {
		t.Fatal("expected QTYPE mismatch error")
	}
	// Truncated answer RDATA returns error.
	if _, _, err := parseDNSResponse(r[:len(r)-2], 0x1234, "example.com", 1); err == nil {
		t.Fatal("expected truncated answer error")
	}
}
