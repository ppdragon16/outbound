package snell

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	cryptorand "crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"golang.org/x/crypto/argon2"
)

type fakeNetDialer struct {
	addr     string
	dialCnt  atomic.Int32
	closed   atomic.Bool
	dialHook func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (f *fakeNetDialer) Alive() bool       { return true }
func (f *fakeNetDialer) Connect() error    { return nil }
func (f *fakeNetDialer) Disconnect() error { f.closed.Store(true); return nil }
func (f *fakeNetDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	f.dialCnt.Add(1)
	if f.dialHook != nil {
		return f.dialHook(ctx, network, addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}
func (f *fakeNetDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, errors.New("unused")
}

// --- minimal test server speaking Snell v4 and v6 ---

type serverCodec struct {
	version int
	psk     []byte
	mode    V6Mode
	profile *v6Profile
	r       recordReader
	w       recordWriter
	rBuf    []byte
}

func newServerCodec(conn net.Conn, version int, psk []byte, mode V6Mode) *serverCodec {
	var prof *v6Profile
	if version == Version6 && mode == V6ModeDefault {
		prof = newV6Profile(psk)
	}
	s := newSnellSession(conn, version, psk, mode, prof)
	return &serverCodec{
		version: version,
		psk:     psk,
		mode:    mode,
		profile: prof,
		r:       s.r,
		w:       s.w,
	}
}

func (sc *serverCodec) release() {
	sc.r.release()
}

func (sc *serverCodec) readByte() (byte, error) {
	for len(sc.rBuf) == 0 {
		rec, err := sc.r.readRecord()
		if err != nil {
			return 0, err
		}
		sc.rBuf = rec
	}
	b := sc.rBuf[0]
	sc.rBuf = sc.rBuf[1:]
	return b, nil
}

func (sc *serverCodec) readFull(dst []byte) error {
	read := 0
	for read < len(dst) {
		if len(sc.rBuf) == 0 {
			rec, err := sc.r.readRecord()
			if err != nil {
				return err
			}
			sc.rBuf = rec
		}
		n := copy(dst[read:], sc.rBuf)
		sc.rBuf = sc.rBuf[n:]
		read += n
	}
	return nil
}

type parsedReq struct {
	cmd     byte
	userKey string
	host    string
	port    uint16
}

func (sc *serverCodec) readRequest() (parsedReq, error) {
	var hdr [3]byte
	if err := sc.readFull(hdr[:]); err != nil {
		return parsedReq{}, err
	}
	if hdr[0] != RequestVersion {
		return parsedReq{}, errBadHeader
	}
	req := parsedReq{cmd: hdr[1]}
	if hdr[2] > 0 {
		uk := make([]byte, hdr[2])
		if err := sc.readFull(uk); err != nil {
			return parsedReq{}, err
		}
		req.userKey = string(uk)
	}
	if req.cmd == CommandConnect || req.cmd == CommandConnectV2 {
		hl, err := sc.readByte()
		if err != nil {
			return parsedReq{}, err
		}
		hb := make([]byte, hl)
		if err := sc.readFull(hb); err != nil {
			return parsedReq{}, err
		}
		var pb [2]byte
		if err := sc.readFull(pb[:]); err != nil {
			return parsedReq{}, err
		}
		req.host = string(hb)
		req.port = binary.BigEndian.Uint16(pb[:])
	}
	return req, nil
}

type mockServer struct {
	ln      net.Listener
	wg      sync.WaitGroup
	mu      sync.Mutex
	reqs    []parsedReq
	connCnt atomic.Int32
	closed  atomic.Bool
}

func startMockServer(t *testing.T, version int, psk []byte, mode V6Mode, handler func(conn net.Conn, sc *serverCodec, ms *mockServer)) *mockServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ms := &mockServer{ln: ln}
	ms.wg.Add(1)
	go func() {
		defer ms.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			ms.connCnt.Add(1)
			ms.wg.Add(1)
			go func(c net.Conn) {
				defer ms.wg.Done()
				defer c.Close()
				sc := newServerCodec(c, version, psk, mode)
				defer sc.release()
				handler(c, sc, ms)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		ms.closed.Store(true)
		_ = ln.Close()
		ms.wg.Wait()
	})
	return ms
}

func (ms *mockServer) recordReq(r parsedReq) {
	ms.mu.Lock()
	ms.reqs = append(ms.reqs, r)
	ms.mu.Unlock()
}

func newTestDialer(t *testing.T, addr string, cfg Config) (*Dialer, *fakeNetDialer) {
	t.Helper()
	parent := &fakeNetDialer{addr: addr}
	d, err := NewDialer(parent, protocol.Header{
		ProxyAddress: addr,
		Feature1:     &cfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	sd := d.(*Dialer)
	t.Cleanup(func() { _ = sd.Disconnect() })
	return sd, parent
}

func TestV4AndV6ModesTCPAndReuse(t *testing.T) {
	cases := []struct {
		name    string
		version int
		psk     string
		mode    V6Mode
		userKey string
	}{
		{"v4", Version4, "short-psk", V6ModeDefault, ""},
		{"v4-userkey", Version4, "short-psk", V6ModeDefault, "alice"},
		{"v6-default", Version6, "snell-v6-secret-psk-123", V6ModeDefault, "bob"},
		{"v6-unshaped", Version6, "snell-v6-secret-psk-123", V6ModeUnshaped, "carol"},
		{"v6-unsafe-raw", Version6, "snell-v6-secret-psk-123", V6ModeUnsafeRaw, "dave"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ms := startMockServer(t, tc.version, []byte(tc.psk), tc.mode, func(_ net.Conn, sc *serverCodec, ms *mockServer) {
				for {
					req, err := sc.readRequest()
					if err != nil {
						return
					}
					ms.recordReq(req)
					// Read all request body until zero-chunk.
					var body bytes.Buffer
					if len(sc.rBuf) > 0 {
						body.Write(sc.rBuf)
						sc.rBuf = nil
					}
					for {
						rec, err := sc.r.readRecord()
						if err == errZeroChunk {
							break
						}
						if err != nil {
							return
						}
						body.Write(rec)
					}
					// Coalesce ReplyTunnel + echoed payload.
					resp := append([]byte{ReplyTunnel}, body.Bytes()...)
					if err := sc.w.writeStream(resp); err != nil {
						return
					}
					if err := sc.w.writeZeroChunk(); err != nil {
						return
					}
					if req.cmd != CommandConnectV2 {
						return
					}
				}
			})

			// Non-reuse TCP
			d, _ := newTestDialer(t, ms.ln.Addr().String(), Config{
				Version: tc.version,
				PSK:     []byte(tc.psk),
				UserKey: []byte(tc.userKey),
				Mode:    tc.mode,
				Reuse:   false,
			})
			c, err := d.DialContext(context.Background(), "tcp", "example.com:443")
			if err != nil {
				t.Fatal(err)
			}
			payload := bytes.Repeat([]byte("hello-snell!"), 12000) // > 128 KiB, multi-record
			if _, err := c.Write(payload); err != nil {
				t.Fatal(err)
			}
			if err := c.(netproxy.CloseWriter).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(c)
			if err != nil {
				t.Fatal(err)
			}
			_ = c.Close()
			if !bytes.Equal(got, payload) {
				t.Fatalf("payload mismatch: got %d want %d", len(got), len(payload))
			}

			// Reuse TCP: 3 sequential streams must share 1 underlying TCP conn.
			dReuse, parentReuse := newTestDialer(t, ms.ln.Addr().String(), Config{
				Version: tc.version,
				PSK:     []byte(tc.psk),
				UserKey: []byte(tc.userKey),
				Mode:    tc.mode,
				Reuse:   true,
			})
			for i := range 3 {
				rc, err := dReuse.DialContext(context.Background(), "tcp", "reuse.test:80")
				if err != nil {
					t.Fatalf("reuse dial %d: %v", i, err)
				}
				msg := []byte(strings.Repeat("R", 1024*(i+1)))
				if _, err := rc.Write(msg); err != nil {
					t.Fatalf("reuse write %d: %v", i, err)
				}
				if err := rc.(netproxy.CloseWriter).CloseWrite(); err != nil {
					t.Fatalf("reuse closewrite %d: %v", i, err)
				}
				got, err := io.ReadAll(rc)
				if err != nil {
					t.Fatalf("reuse read %d: %v", i, err)
				}
				if !bytes.Equal(got, msg) {
					t.Fatalf("reuse %d mismatch", i)
				}
				if err := rc.Close(); err != nil {
					t.Fatalf("reuse close %d: %v", i, err)
				}
			}
			if got := parentReuse.dialCnt.Load(); got < 1 || got > 2 {
				t.Fatalf("reuse opened %d underlying TCP conns across 3 streams, want 1..2 (1 cold + up to 1 warm spare)", got)
			}

			ms.mu.Lock()
			defer ms.mu.Unlock()
			if len(ms.reqs) != 4 {
				t.Fatalf("got %d requests, want 4", len(ms.reqs))
			}
			if ms.reqs[0].cmd != CommandConnect || ms.reqs[0].userKey != tc.userKey || ms.reqs[0].host != "example.com" || ms.reqs[0].port != 443 {
				t.Fatalf("unexpected non-reuse req: %+v", ms.reqs[0])
			}
			for i := 1; i <= 3; i++ {
				if ms.reqs[i].cmd != CommandConnectV2 || ms.reqs[i].userKey != tc.userKey || ms.reqs[i].host != "reuse.test" || ms.reqs[i].port != 80 {
					t.Fatalf("unexpected reuse req %d: %+v", i, ms.reqs[i])
				}
			}
		})
	}
}

func TestReuseStaleRetryAndDirtyDrop(t *testing.T) {
	psk := []byte("snell-v6-reuse-test-key")
	var seq atomic.Int32
	ms := startMockServer(t, Version6, psk, V6ModeUnshaped, func(conn net.Conn, sc *serverCodec, _ *mockServer) {
		n := seq.Add(1)
		if n == 1 {
			// Stream 1 succeeds and returns to pool; then server closes on stream 2.
			_, err := sc.readRequest()
			if err != nil {
				return
			}
			for {
				_, err := sc.r.readRecord()
				if err == errZeroChunk {
					break
				}
				if err != nil {
					return
				}
			}
			_ = sc.w.writeStream([]byte{ReplyTunnel, 'o', 'k'})
			_ = sc.w.writeZeroChunk()
			// Close before handling next request to make pooled session stale.
			return
		}
		_, err := sc.readRequest()
		if err != nil {
			return
		}
		for {
			_, err := sc.r.readRecord()
			if err == errZeroChunk {
				break
			}
			if err != nil {
				return
			}
		}
		_ = sc.w.writeStream([]byte{ReplyTunnel, 'o', 'k', '2'})
		_ = sc.w.writeZeroChunk()
		// Stay open on conn 2 to deterministically serve c3's ReplyError on the reused session.
		if _, err := sc.readRequest(); err != nil {
			return
		}
		_ = sc.w.writeStream([]byte{ReplyError, 0x65, 3, 'b', 'a', 'd'})
	})

	d, parent := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnshaped,
		Reuse:   true,
	})
	d.pool.disableWarm = true

	// First request returns session cleanly to pool.
	c1, err := d.DialContext(context.Background(), "tcp", "a.test:80")
	if err != nil {
		t.Fatal(err)
	}
	_ = c1.(netproxy.CloseWriter).CloseWrite()
	got1, err := io.ReadAll(c1)
	if err != nil || string(got1) != "ok" {
		t.Fatalf("c1 got %q err %v", got1, err)
	}
	_ = c1.Close()

	// Close the underlying pooled conn directly to deterministically exercise stale-idle retry.
	d.pool.mu.Lock()
	if len(d.pool.entries) == 1 {
		_ = d.pool.entries[0].session.conn.Close()
	}
	d.pool.mu.Unlock()

	// Second request hits stale pooled conn, discards it, and retries cleanly on conn 2.
	c2, err := d.DialContext(context.Background(), "tcp", "b.test:80")
	if err != nil {
		t.Fatal(err)
	}
	_ = c2.(netproxy.CloseWriter).CloseWrite()
	got2, err := io.ReadAll(c2)
	if err != nil || string(got2) != "ok2" {
		t.Fatalf("c2 got %q err %v, want ok2", got2, err)
	}
	_ = c2.Close()

	// Dirty conn (ReplyError) must NOT put session back in pool.
	c3, err := d.DialContext(context.Background(), "tcp", "c.test:80")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c3.Write([]byte("trigger-err")); err != nil {
		t.Fatal(err)
	}
	_ = c3.(netproxy.CloseWriter).CloseWrite()
	if _, err := io.ReadAll(c3); err == nil || !strings.Contains(err.Error(), "bad") {
		t.Fatalf("expected ReplyError 'bad' from c3, got %v", err)
	}
	_ = c3.Close()
	d.pool.mu.Lock()
	poolLen := len(d.pool.entries)
	d.pool.mu.Unlock()
	if poolLen != 0 {
		t.Fatalf("dirty conn leaked back into pool: len=%d", poolLen)
	}
	if parent.dialCnt.Load() < 2 {
		t.Fatalf("expected >= 2 dials, got %d", parent.dialCnt.Load())
	}
}

func TestReplyErrorTCPAndUDP(t *testing.T) {
	psk := []byte("err-psk-1234567890")
	ms := startMockServer(t, Version4, psk, V6ModeDefault, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		_, err := sc.readRequest()
		if err != nil {
			return
		}
		msg := "upstream refused"
		reply := make([]byte, 0, 3+len(msg))
		reply = append(reply, ReplyError, 0x65, byte(len(msg)))
		reply = append(reply, msg...)
		_ = sc.w.writeStream(reply)
	})

	d, _ := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version4,
		PSK:     psk,
	})

	// TCP error
	c, err := d.DialContext(context.Background(), "tcp", "fail.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var buf [16]byte
	_, err = c.Read(buf[:])
	if err == nil || !strings.Contains(err.Error(), "101") || !strings.Contains(err.Error(), "upstream refused") {
		t.Fatalf("unexpected TCP error: %v", err)
	}

	// UDP error surfaced during ListenPacket
	if _, err := d.ListenPacket(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "upstream refused") {
		t.Fatalf("unexpected UDP error: %v", err)
	}
}

func TestUDPOverTCPV4AndV6(t *testing.T) {
	cases := []struct {
		name    string
		version int
		psk     string
		mode    V6Mode
	}{
		{"v4", Version4, "udp-psk-v4", V6ModeDefault},
		{"v6-default", Version6, "udp-psk-v6-default-123", V6ModeDefault},
		{"v6-unshaped", Version6, "udp-psk-v6-unshaped-123", V6ModeUnshaped},
		{"v6-unsafe-raw", Version6, "udp-psk-v6-raw-123456", V6ModeUnsafeRaw},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ms := startMockServer(t, tc.version, []byte(tc.psk), tc.mode, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
				req, err := sc.readRequest()
				if err != nil || req.cmd != CommandUDP {
					return
				}
				if len(sc.rBuf) != 0 {
					t.Errorf("server received coalesced bytes with CommandUDP: %d", len(sc.rBuf))
					return
				}
				if err := sc.w.writeStream([]byte{ReplyTunnel}); err != nil {
					return
				}
				for {
					pkt, err := sc.r.readRecord()
					if err != nil {
						return
					}
					if len(pkt) < 2 || pkt[0] != UDPCommandForward {
						return
					}
					// Send an unknown-atyp frame before the real reply to verify skipping.
					_ = sc.w.writePacket([]byte{0x09, 0x01, 0x02, 0x03})
					var resp []byte
					if pkt[1] != 0 {
						hl := int(pkt[1])
						payload := pkt[2+hl+2:]
						resp = append([]byte{UDPAddrIPv4, 1, 2, 3, 4, 0x00, 0x35}, payload...)
					} else if pkt[2] == UDPAddrIPv4 {
						payload := pkt[9:]
						resp = append([]byte{UDPAddrIPv4}, pkt[3:9]...)
						resp = append(resp, payload...)
					} else if pkt[2] == UDPAddrIPv6 {
						payload := pkt[21:]
						resp = append([]byte{UDPAddrIPv6}, pkt[3:21]...)
						resp = append(resp, payload...)
					}
					if err := sc.w.writePacket(resp); err != nil {
						return
					}
				}
			})

			d, _ := newTestDialer(t, ms.ln.Addr().String(), Config{
				Version: tc.version,
				PSK:     []byte(tc.psk),
				Mode:    tc.mode,
			})
			pc, err := d.ListenPacket(context.Background(), "")
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()

			// IPv4 via AddrPort fast path
			ap4 := netip.MustParseAddrPort("8.8.8.8:53")
			apc := pc.(*packetConn)
			if _, err := apc.WriteToAddrPort([]byte("ping4"), ap4); err != nil {
				t.Fatal(err)
			}
			var buf [2048]byte
			n, from, err := apc.ReadFromAddrPort(buf[:])
			if err != nil || from != ap4 || string(buf[:n]) != "ping4" {
				t.Fatalf("v4 udp got (%q, %v, %v)", buf[:n], from, err)
			}

			// IPv6
			ap6 := netip.MustParseAddrPort("[2001:4860:4860::8888]:53")
			if _, err := pc.WriteTo([]byte("ping6"), net.UDPAddrFromAddrPort(ap6)); err != nil {
				t.Fatal(err)
			}
			n, fromAddr, err := pc.ReadFrom(buf[:])
			if err != nil || fromAddr.String() != ap6.String() || string(buf[:n]) != "ping6" {
				t.Fatalf("v6 udp got (%q, %v, %v)", buf[:n], fromAddr, err)
			}

			// Domain address
			if _, err := pc.WriteTo([]byte("pingd"), netproxy.NewAddr("udp", "dns.google:53")); err != nil {
				t.Fatal(err)
			}
			n, from, err = apc.ReadFromAddrPort(buf[:])
			if err != nil || from.String() != "1.2.3.4:53" || string(buf[:n]) != "pingd" {
				t.Fatalf("domain udp got (%q, %v, %v)", buf[:n], from, err)
			}

			// Oversized payload rejected
			maxP := V4MaxPayload
			if tc.version == Version6 {
				maxP = V6MaxPayload
			}
			if _, err := apc.WriteToAddrPort(make([]byte, maxP), ap4); err == nil {
				t.Fatal("expected oversized UDP write error")
			}

			// BindPacketConn via DialContext("udp", ...)
			bc, err := d.DialContext(context.Background(), "udp", "1.1.1.1:53")
			if err != nil {
				t.Fatal(err)
			}
			defer bc.Close()
			if _, err := bc.Write([]byte("bound")); err != nil {
				t.Fatal(err)
			}
			n, err = bc.Read(buf[:])
			if err != nil || string(buf[:n]) != "bound" {
				t.Fatalf("bound udp got (%q, %v)", buf[:n], err)
			}
		})
	}
}

func TestContextCancellationUnblocksHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		// Hold open without replying.
		time.Sleep(2 * time.Second)
	}()

	d, _ := newTestDialer(t, ln.Addr().String(), Config{
		Version: Version4,
		PSK:     []byte("cancel-psk"),
	})
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = d.ListenPacket(ctx, "")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancellation took too long: %v", elapsed)
	}
}

func TestV6ProfileDeterminismAndSaltRoundTrip(t *testing.T) {
	psk := []byte("deterministic-test-psk")
	p1 := newV6Profile(psk)
	p2 := newV6Profile(psk)
	if p1.saltBlockLen != p2.saltBlockLen || p1.saltPerm != p2.saltPerm || p1.saltMasks != p2.saltMasks {
		t.Fatal("v6 profile is not deterministic")
	}
	var salt [SaltLen]byte
	_, _ = io.ReadFull(cryptorand.Reader, salt[:])
	block := make([]byte, p1.saltBlockLen)
	p1.fillPadding(0xffffffff, block)
	p1.writeSaltBlock(salt[:], block)
	got := p2.extractSalt(block)
	if got != salt {
		t.Fatalf("salt round-trip mismatch: got %x want %x", got, salt)
	}
}

func TestV4BitCountPaddingAndCipher(t *testing.T) {
	var salt [SaltLen]byte
	_, _ = io.ReadFull(cryptorand.Reader, salt[:])
	aead, err := deriveAEAD([]byte("test-psk"), salt[:])
	if err != nil {
		t.Fatal(err)
	}
	if aead.Overhead() != AEADTagLen {
		t.Fatalf("unexpected overhead %d", aead.Overhead())
	}
	var nonce [NonceLen]byte
	var _ cipher.AEAD = aead
	incrementNonce(&nonce)
	if nonce[0] != 1 {
		t.Fatalf("unexpected nonce[0]=%d", nonce[0])
	}
	pad := make([]byte, 300)
	payloadCipher := bytes.Repeat([]byte{0x55}, 128) // ratio = 1.0 -> exercises bit-count shuffle
	if err := fillV4Padding(pad, payloadCipher); err != nil {
		t.Fatal(err)
	}
}

func TestSteadyStateZeroAlloc(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version int
		psk     string
		mode    V6Mode
	}{
		{"v4", Version4, "alloc-psk", V6ModeDefault},
		{"v6-default", Version6, "alloc-psk-v6-123456", V6ModeDefault},
		{"v6-unshaped", Version6, "alloc-psk-v6-123456", V6ModeUnshaped},
		{"v6-unsafe-raw", Version6, "alloc-psk-v6-123456", V6ModeUnsafeRaw},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			c1, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			c2, err := ln.Accept()
			if err != nil {
				_ = c1.Close()
				t.Fatal(err)
			}
			defer c1.Close()
			defer c2.Close()

			var prof *v6Profile
			if tc.version == Version6 && tc.mode == V6ModeDefault {
				prof = newV6Profile([]byte(tc.psk))
			}
			client := newSnellSession(c1, tc.version, []byte(tc.psk), tc.mode, prof)
			server := newSnellSession(c2, tc.version, []byte(tc.psk), tc.mode, prof)
			defer client.close()
			defer server.close()

			msg := make([]byte, 512)
			recv := make([]byte, 512)
			done := make(chan struct{})
			go func() {
				defer close(done)
				for {
					rec, err := server.r.readRecord()
					if err != nil {
						return
					}
					if err := server.w.writeStream(rec); err != nil {
						return
					}
				}
			}()

			// Warm up (initializes salt, AEAD, AdaptiveReader, pooled buffers).
			if err := client.writeStream(msg); err != nil {
				t.Fatal(err)
			}
			client.rMu.Lock()
			client.replyRead = true
			client.rMu.Unlock()
			for got := 0; got < len(recv); {
				n, err := client.readStream(recv[got:])
				if err != nil {
					t.Fatal(err)
				}
				got += n
			}

			allocs := testing.AllocsPerRun(50, func() {
				if err := client.writeStream(msg); err != nil {
					t.Fatal(err)
				}
				got := 0
				for got < len(recv) {
					n, err := client.readStream(recv[got:])
					if err != nil {
						t.Fatal(err)
					}
					got += n
				}
			})
			_ = c1.Close()
			<-done
			if allocs > 0 {
				t.Fatalf("%s steady-state allocs/op = %.2f, want 0", tc.name, allocs)
			}
		})
	}
}

func TestReuseConnConcurrentReadWriteCloseAndEOFGuards(t *testing.T) {
	psk := []byte("snell-v6-concurrent-test-key")
	ms := startMockServer(t, Version6, psk, V6ModeUnshaped, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		for {
			_, err := sc.readRequest()
			if err != nil {
				return
			}
			sc.rBuf = nil
			_ = sc.w.writeStream([]byte{ReplyTunnel, 'o', 'k'})
			_ = sc.w.writeZeroChunk()
			for {
				_, err := sc.r.readRecord()
				if err == errZeroChunk {
					break
				}
				if err != nil {
					return
				}
			}
		}
	})

	d, _ := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnshaped,
		Reuse:   true,
	})

	// EOF / CloseWrite guards.
	c, err := d.DialContext(context.Background(), "tcp", "g.test:80")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "ok" {
		t.Fatalf("got %q err %v", got, err)
	}
	var b [8]byte
	if n, err := c.Read(b[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("post-EOF Read got (%d, %v), want (0, EOF)", n, err)
	}
	if err := c.(netproxy.CloseWriter).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("after-fin")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("post-CloseWrite Write err = %v, want ErrClosed", err)
	}
	_ = c.Close()

	// Concurrent Read / Write / Close race stress.
	for range 20 {
		rc, err := d.DialContext(context.Background(), "tcp", "r.test:80")
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			var buf [64]byte
			_, _ = rc.Read(buf[:])
		}()
		go func() {
			defer wg.Done()
			_, _ = rc.Write([]byte("race-payload"))
		}()
		go func() {
			defer wg.Done()
			_ = rc.Close()
		}()
		wg.Wait()
	}

	// Disconnect closes pool and rejects subsequent dials.
	_ = d.Disconnect()
	if _, err := d.DialContext(context.Background(), "tcp", "closed.test:80"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("post-Disconnect DialContext err = %v, want ErrClosed", err)
	}
}

func TestUDPRejectsPortZero(t *testing.T) {
	psk := []byte("udp-port0-psk")
	ms := startMockServer(t, Version4, psk, V6ModeDefault, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		req, err := sc.readRequest()
		if err != nil || req.cmd != CommandUDP {
			return
		}
		_ = sc.w.writeStream([]byte{ReplyTunnel})
		time.Sleep(100 * time.Millisecond)
	})
	d, _ := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version4,
		PSK:     psk,
	})
	pc, err := d.ListenPacket(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if _, err := pc.(*packetConn).WriteToAddrPort([]byte("x"), netip.MustParseAddrPort("8.8.8.8:0")); !errors.Is(err, errInvalidUDPAddr) {
		t.Fatalf("expected errInvalidUDPAddr for port 0, got %v", err)
	}
}

func TestZeroLengthWriteIsNoOp(t *testing.T) {
	cases := []struct {
		name    string
		version int
		psk     string
		mode    V6Mode
	}{
		{"v4", Version4, "zero-write-v4", V6ModeDefault},
		{"v6-default", Version6, "zero-write-v6-def-123", V6ModeDefault},
		{"v6-unshaped", Version6, "zero-write-v6-unsh-12", V6ModeUnshaped},
		{"v6-unsafe-raw", Version6, "zero-write-v6-raw-123", V6ModeUnsafeRaw},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ms := startMockServer(t, tc.version, []byte(tc.psk), tc.mode, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
				for {
					req, err := sc.readRequest()
					if err != nil {
						return
					}
					var body bytes.Buffer
					if len(sc.rBuf) > 0 {
						body.Write(sc.rBuf)
						sc.rBuf = nil
					}
					for {
						rec, err := sc.r.readRecord()
						if err == errZeroChunk {
							break
						}
						if err != nil {
							return
						}
						body.Write(rec)
					}
					resp := append([]byte{ReplyTunnel}, body.Bytes()...)
					if err := sc.w.writeStream(resp); err != nil {
						return
					}
					if err := sc.w.writeZeroChunk(); err != nil {
						return
					}
					if req.cmd != CommandConnectV2 {
						return
					}
				}
			})

			for _, reuse := range []bool{false, true} {
				d, parent := newTestDialer(t, ms.ln.Addr().String(), Config{
					Version: tc.version,
					PSK:     []byte(tc.psk),
					Mode:    tc.mode,
					Reuse:   reuse,
				})
				rounds := 1
				if reuse {
					rounds = 3
				}
				for i := range rounds {
					c, err := d.DialContext(context.Background(), "tcp", "zero.test:80")
					if err != nil {
						t.Fatalf("reuse=%v round %d dial: %v", reuse, i, err)
					}
					if n, err := c.Write(nil); n != 0 || err != nil {
						t.Fatalf("reuse=%v Write(nil) = (%d, %v)", reuse, n, err)
					}
					if n, err := c.Write([]byte{}); n != 0 || err != nil {
						t.Fatalf("reuse=%v Write(empty) = (%d, %v)", reuse, n, err)
					}
					if _, err := c.Write([]byte("hello-")); err != nil {
						t.Fatalf("reuse=%v first Write: %v", reuse, err)
					}
					if n, err := c.Write(nil); n != 0 || err != nil {
						t.Fatalf("reuse=%v mid Write(nil) = (%d, %v)", reuse, n, err)
					}
					if _, err := c.Write([]byte("world")); err != nil {
						t.Fatalf("reuse=%v second Write: %v", reuse, err)
					}
					if err := c.(netproxy.CloseWriter).CloseWrite(); err != nil {
						t.Fatalf("reuse=%v CloseWrite: %v", reuse, err)
					}
					got, err := io.ReadAll(c)
					if err != nil || string(got) != "hello-world" {
						t.Fatalf("reuse=%v round %d got (%q, %v), want (hello-world, nil)", reuse, i, got, err)
					}
					if err := c.Close(); err != nil {
						t.Fatalf("reuse=%v close: %v", reuse, err)
					}
				}
				if reuse && parent.dialCnt.Load() > 2 {
					t.Fatalf("expected <= 2 TCP conns (1 cold + 1 warm spare) across %d rounds, got %d", rounds, parent.dialCnt.Load())
				}
			}
		})
	}
}

func TestWriteCloseWriteRaceAndReuseIntegrity(t *testing.T) {
	psk := []byte("write-closewrite-race-psk")
	ms := startMockServer(t, Version6, psk, V6ModeUnshaped, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		for {
			req, err := sc.readRequest()
			if err != nil {
				return
			}
			// Drain stream until zero-chunk. Any trailing bytes written after
			// zero-chunk would break the next readRequest() on reuse!
			if len(sc.rBuf) > 0 {
				sc.rBuf = nil
			}
			for {
				_, err := sc.r.readRecord()
				if err == errZeroChunk {
					break
				}
				if err != nil {
					return
				}
			}
			if err := sc.w.writeStream([]byte{ReplyTunnel, 'o', 'k'}); err != nil {
				return
			}
			if err := sc.w.writeZeroChunk(); err != nil {
				return
			}
			if req.cmd != CommandConnectV2 {
				return
			}
		}
	})

	for _, reuse := range []bool{false, true} {
		d, _ := newTestDialer(t, ms.ln.Addr().String(), Config{
			Version: Version6,
			PSK:     psk,
			Mode:    V6ModeUnshaped,
			Reuse:   reuse,
		})
		payload := bytes.Repeat([]byte("X"), 4096)
		for range 25 {
			c, err := d.DialContext(context.Background(), "tcp", "cw.test:80")
			if err != nil {
				t.Fatalf("reuse=%v dial: %v", reuse, err)
			}
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = c.Write(payload)
			}()
			go func() {
				defer wg.Done()
				_ = c.(netproxy.CloseWriter).CloseWrite()
			}()
			wg.Wait()
			got, err := io.ReadAll(c)
			if err != nil || string(got) != "ok" {
				t.Fatalf("reuse=%v stream corrupted: got (%q, %v), want (ok, nil)", reuse, got, err)
			}
			if err := c.Close(); err != nil {
				t.Fatalf("reuse=%v close: %v", reuse, err)
			}
		}
	}
}

func TestReuseConnSetDeadlineAfterCloseDoesNotAffectNextBorrower(t *testing.T) {
	psk := []byte("reuse-deadline-guard-psk")
	releaseSecond := make(chan struct{})
	var reqNum atomic.Int32
	ms := startMockServer(t, Version6, psk, V6ModeUnshaped, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		for {
			_, err := sc.readRequest()
			if err != nil {
				return
			}
			n := reqNum.Add(1)
			sc.rBuf = nil
			for {
				_, err := sc.r.readRecord()
				if err == errZeroChunk {
					break
				}
				if err != nil {
					return
				}
			}
			if n == 2 {
				<-releaseSecond
			}
			_ = sc.w.writeStream([]byte{ReplyTunnel, 'o', 'k'})
			_ = sc.w.writeZeroChunk()
		}
	})

	d, parent := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnshaped,
		Reuse:   true,
	})
	d.pool.disableWarm = true

	// Stream 1 returns cleanly to pool.
	c1, err := d.DialContext(context.Background(), "tcp", "d1.test:80")
	if err != nil {
		t.Fatal(err)
	}
	_ = c1.(netproxy.CloseWriter).CloseWrite()
	if got, err := io.ReadAll(c1); err != nil || string(got) != "ok" {
		t.Fatalf("c1 got (%q, %v)", got, err)
	}
	if err := c1.Close(); err != nil {
		t.Fatal(err)
	}

	// Stream 2 borrows the exact same underlying session.
	c2, err := d.DialContext(context.Background(), "tcp", "d2.test:80")
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if parent.dialCnt.Load() != 1 {
		t.Fatalf("expected 1 TCP dial, got %d", parent.dialCnt.Load())
	}

	// Delayed deadline mutations on closed c1 must fail and leave c2 intact.
	past := time.Now().Add(-time.Second)
	if err := c1.SetDeadline(past); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("c1.SetDeadline = %v, want ErrClosed", err)
	}
	if err := c1.SetReadDeadline(past); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("c1.SetReadDeadline = %v, want ErrClosed", err)
	}
	if err := c1.SetWriteDeadline(past); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("c1.SetWriteDeadline = %v, want ErrClosed", err)
	}

	_ = c2.(netproxy.CloseWriter).CloseWrite()
	readDone := make(chan struct{})
	var got2 []byte
	var err2 error
	go func() {
		defer close(readDone)
		got2, err2 = io.ReadAll(c2)
	}()
	time.Sleep(50 * time.Millisecond)
	close(releaseSecond)
	<-readDone
	if err2 != nil || string(got2) != "ok" {
		t.Fatalf("c2 affected by c1 deadline: got (%q, %v), want (ok, nil)", got2, err2)
	}
}

func TestDialerConnectReopensPoolAndDrainsStale(t *testing.T) {
	psk := []byte("connect-reopen-pool-psk")
	ms := startMockServer(t, Version6, psk, V6ModeUnshaped, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		for {
			_, err := sc.readRequest()
			if err != nil {
				return
			}
			sc.rBuf = nil
			for {
				_, err := sc.r.readRecord()
				if err == errZeroChunk {
					break
				}
				if err != nil {
					return
				}
			}
			_ = sc.w.writeStream([]byte{ReplyTunnel, 'o', 'k'})
			_ = sc.w.writeZeroChunk()
		}
	})

	d, parent := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnshaped,
		Reuse:   true,
	})
	d.pool.disableWarm = true

	roundTrip := func() {
		t.Helper()
		c, err := d.DialContext(context.Background(), "tcp", "reopen.test:80")
		if err != nil {
			t.Fatal(err)
		}
		_ = c.(netproxy.CloseWriter).CloseWrite()
		got, err := io.ReadAll(c)
		if err != nil || string(got) != "ok" {
			t.Fatalf("got (%q, %v), want (ok, nil)", got, err)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}

	// Stream 1 populates pool.
	roundTrip()
	if parent.dialCnt.Load() != 1 {
		t.Fatalf("expected 1 dial, got %d", parent.dialCnt.Load())
	}

	// Connect() without Disconnect() drains stale idle sessions.
	if err := d.Connect(); err != nil {
		t.Fatal(err)
	}
	roundTrip()
	if parent.dialCnt.Load() != 2 {
		t.Fatalf("expected Connect to flush idle pool and trigger dial 2, got %d", parent.dialCnt.Load())
	}

	// Disconnect() closes pool; DialContext returns ErrClosed until Connect().
	if err := d.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DialContext(context.Background(), "tcp", "down.test:80"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("post-Disconnect err = %v, want ErrClosed", err)
	}
	if err := d.Connect(); err != nil {
		t.Fatal(err)
	}
	roundTrip()
	if parent.dialCnt.Load() != 3 {
		t.Fatalf("expected dial 3 after Disconnect+Connect, got %d", parent.dialCnt.Load())
	}
}

func TestReusePoolReleasesBuffersWhenIdle(t *testing.T) {
	psk := []byte("reuse-release-buf-psk")
	big := bytes.Repeat([]byte("Z"), 16<<10)
	ms := startMockServer(t, Version6, psk, V6ModeUnshaped, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		_, err := sc.readRequest()
		if err != nil {
			return
		}
		sc.rBuf = nil
		for {
			_, err := sc.r.readRecord()
			if err == errZeroChunk {
				break
			}
			if err != nil {
				return
			}
		}
		resp := make([]byte, 1+len(big))
		resp[0] = ReplyTunnel
		copy(resp[1:], big)
		_ = sc.w.writeStream(resp)
		_ = sc.w.writeZeroChunk()
	})

	d, _ := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnshaped,
		Reuse:   true,
	})
	d.pool.disableWarm = true

	c, err := d.DialContext(context.Background(), "tcp", "buf.test:80")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(big); err != nil {
		t.Fatal(err)
	}
	_ = c.(netproxy.CloseWriter).CloseWrite()
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, big) {
		t.Fatalf("payload mismatch: len=%d err=%v", len(got), err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	d.pool.mu.Lock()
	defer d.pool.mu.Unlock()
	if len(d.pool.entries) != 1 {
		t.Fatalf("expected 1 pooled session, got %d", len(d.pool.entries))
	}
	r := d.pool.entries[0].session.r.(*v6UnshapedReader)
	if r.buf != nil {
		t.Fatalf("idle pooled reader retained buf of cap=%d", cap(r.buf))
	}
	if r.ar != nil {
		t.Fatal("idle pooled reader retained AdaptiveReader")
	}
}

type writeCountingConn struct {
	net.Conn
	writes atomic.Int32
}

func (c *writeCountingConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(p)
}

func TestV4InitialLargeWriteIsBatched(t *testing.T) {
	psk := []byte("v4-batch-psk")
	payload := bytes.Repeat([]byte("B"), 64<<10)
	ms := startMockServer(t, Version4, psk, V6ModeDefault, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		if _, err := sc.readRequest(); err != nil {
			return
		}
		var body bytes.Buffer
		if len(sc.rBuf) > 0 {
			body.Write(sc.rBuf)
			sc.rBuf = nil
		}
		for {
			rec, err := sc.r.readRecord()
			if err == errZeroChunk {
				break
			}
			if err != nil {
				return
			}
			body.Write(rec)
		}
		resp := append([]byte{ReplyTunnel}, body.Bytes()...)
		_ = sc.w.writeStream(resp)
		_ = sc.w.writeZeroChunk()
	})

	var cc *writeCountingConn
	parent := &fakeNetDialer{
		addr: ms.ln.Addr().String(),
		dialHook: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var nd net.Dialer
			c, err := nd.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			cc = &writeCountingConn{Conn: c}
			return cc, nil
		},
	}
	dl, err := NewDialer(parent, protocol.Header{
		ProxyAddress: ms.ln.Addr().String(),
		Feature1:     &Config{Version: Version4, PSK: psk},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dl.Disconnect()

	c, err := dl.DialContext(context.Background(), "tcp", "batch.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	before := cc.writes.Load()
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	after := cc.writes.Load()
	if err := c.(netproxy.CloseWriter).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("v4 batch echo mismatch: len=%d err=%v", len(got), err)
	}
	// Without batching, a fresh 64 KiB v4 write produces ~55-70 Write calls.
	// With streamFlushThreshold batching it takes only 1-2 Write calls.
	if calls := after - before; calls > 4 {
		t.Fatalf("v4 64KiB write made %d underlying Write calls, want <= 4", calls)
	}
}

func TestUDPSteadyStateZeroAlloc(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version int
		psk     string
		mode    V6Mode
	}{
		{"v4", Version4, "udp-alloc-v4", V6ModeDefault},
		{"v6-default", Version6, "udp-alloc-v6-123456", V6ModeDefault},
		{"v6-unshaped", Version6, "udp-alloc-v6-123456", V6ModeUnshaped},
		{"v6-unsafe-raw", Version6, "udp-alloc-v6-123456", V6ModeUnsafeRaw},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			c1, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			c2, err := ln.Accept()
			if err != nil {
				_ = c1.Close()
				t.Fatal(err)
			}
			defer c1.Close()
			defer c2.Close()

			var prof *v6Profile
			if tc.version == Version6 && tc.mode == V6ModeDefault {
				prof = newV6Profile([]byte(tc.psk))
			}
			client := newSnellSession(c1, tc.version, []byte(tc.psk), tc.mode, prof)
			server := newSnellSession(c2, tc.version, []byte(tc.psk), tc.mode, prof)
			defer client.close()
			defer server.close()

			done := make(chan struct{})
			go func() {
				defer close(done)
				var reply [2048]byte
				for {
					pkt, err := server.r.readRecord()
					if err != nil {
						return
					}
					if len(pkt) < 9 {
						return
					}
					reply[0] = UDPAddrIPv4
					copy(reply[1:7], pkt[3:9])
					n := 7 + copy(reply[7:], pkt[9:])
					if err := server.w.writePacket(reply[:n]); err != nil {
						return
					}
				}
			}()

			pc := newPacketConn(client)
			ap := netip.MustParseAddrPort("8.8.8.8:53")
			msg := make([]byte, 256)
			recv := make([]byte, 2048)

			// Warm up (salt, AEAD, AdaptiveReader, pool size classes).
			for range 16 {
				if _, err := pc.WriteToAddrPort(msg, ap); err != nil {
					t.Fatal(err)
				}
				if _, _, err := pc.ReadFromAddrPort(recv); err != nil {
					t.Fatal(err)
				}
			}

			allocs := testing.AllocsPerRun(50, func() {
				if _, err := pc.WriteToAddrPort(msg, ap); err != nil {
					t.Fatal(err)
				}
				if _, _, err := pc.ReadFromAddrPort(recv); err != nil {
					t.Fatal(err)
				}
			})
			_ = c1.Close()
			<-done
			if allocs > 0 {
				t.Fatalf("%s UDP steady-state allocs/op = %.2f, want 0", tc.name, allocs)
			}
		})
	}
}

func waitForPoolState(t *testing.T, p *sessionPool, cond func(entries, draining int) bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		e, dr := len(p.entries), len(p.draining)
		p.mu.Unlock()
		if cond(e, dr) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	p.mu.Lock()
	e, dr := len(p.entries), len(p.draining)
	p.mu.Unlock()
	t.Fatalf("timed out waiting for pool state (entries=%d, draining=%d)", e, dr)
}

func TestReuseDrainClientClosesFirst(t *testing.T) {
	cases := []struct {
		name    string
		version int
		psk     string
		mode    V6Mode
	}{
		{"v4", Version4, "drain-v4-psk", V6ModeDefault},
		{"v6-default", Version6, "drain-v6-default-psk", V6ModeDefault},
		{"v6-unshaped", Version6, "drain-v6-unshaped-psk", V6ModeUnshaped},
		{"v6-unsafe-raw", Version6, "drain-v6-raw-psk-1234", V6ModeUnsafeRaw},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ms := startMockServer(t, tc.version, []byte(tc.psk), tc.mode, func(_ net.Conn, sc *serverCodec, ms *mockServer) {
				for {
					req, err := sc.readRequest()
					if err != nil {
						return
					}
					ms.recordReq(req)
					var lenBuf [2]byte
					if err := sc.readFull(lenBuf[:]); err != nil {
						return
					}
					qlen := int(binary.BigEndian.Uint16(lenBuf[:]))
					q := make([]byte, qlen)
					if err := sc.readFull(q); err != nil {
						return
					}
					// Reply immediately without sending zero-chunk yet (emulating TCP DNS keep-alive).
					resp := make([]byte, 1+2+len(q))
					resp[0] = ReplyTunnel
					binary.BigEndian.PutUint16(resp[1:3], uint16(len(q)))
					copy(resp[3:], q)
					if err := sc.w.writeStream(resp); err != nil {
						return
					}
					// Wait for client's zero-chunk before sending server zero-chunk.
					for {
						_, err := sc.r.readRecord()
						if errors.Is(err, errZeroChunk) {
							break
						}
						if err != nil {
							return
						}
					}
					if err := sc.w.writeZeroChunk(); err != nil {
						return
					}
				}
			})

			d, parent := newTestDialer(t, ms.ln.Addr().String(), Config{
				Version: tc.version,
				PSK:     []byte(tc.psk),
				Mode:    tc.mode,
				Reuse:   true,
			})

			for i := range 3 {
				c, err := d.DialContext(context.Background(), "tcp", "1.1.1.1:53")
				if err != nil {
					t.Fatalf("round %d dial: %v", i, err)
				}
				query := []byte("dns-query-" + string(rune('0'+i)))
				pkt := make([]byte, 2+len(query))
				binary.BigEndian.PutUint16(pkt[:2], uint16(len(query)))
				copy(pkt[2:], query)
				if _, err := c.Write(pkt); err != nil {
					t.Fatalf("round %d write: %v", i, err)
				}
				var rlenBuf [2]byte
				if _, err := io.ReadFull(c, rlenBuf[:]); err != nil {
					t.Fatalf("round %d read len: %v", i, err)
				}
				rlen := int(binary.BigEndian.Uint16(rlenBuf[:]))
				ans := make([]byte, rlen)
				if _, err := io.ReadFull(c, ans); err != nil {
					t.Fatalf("round %d read body: %v", i, err)
				}
				if !bytes.Equal(ans, query) {
					t.Fatalf("round %d answer mismatch: got %q want %q", i, ans, query)
				}
				// Close immediately WITHOUT reading EOF (exact DnsCheck behavior).
				if err := c.Close(); err != nil {
					t.Fatalf("round %d close: %v", i, err)
				}
				waitForPoolState(t, d.pool, func(entries, draining int) bool {
					return entries >= 1 && draining == 0
				})
			}

			if got := parent.dialCnt.Load(); got < 1 || got > 2 {
				t.Fatalf("expected 1..2 TCP conns (1 cold + 1 warm spare) across 3 DnsCheck rounds, got %d", got)
			}
		})
	}
}

func TestReuseDrainUnreadTailAndTrailingRecords(t *testing.T) {
	psk := []byte("drain-tail-psk-123456")
	var reqSeq atomic.Int32
	ms := startMockServer(t, Version6, psk, V6ModeUnshaped, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		for {
			_, err := sc.readRequest()
			if err != nil {
				return
			}
			sc.rBuf = nil
			n := reqSeq.Add(1)
			if n == 1 {
				// Reply with extra unread bytes inside the same record.
				if err := sc.w.writeStream([]byte{ReplyTunnel, 'A', 'B', 'C', 'D', 'E'}); err != nil {
					return
				}
				for {
					_, err := sc.r.readRecord()
					if errors.Is(err, errZeroChunk) {
						break
					}
					if err != nil {
						return
					}
				}
				// Emit trailing records (< 0x80001) before server zero-chunk.
				if err := sc.w.writeStream(bytes.Repeat([]byte{'T'}, 1024)); err != nil {
					return
				}
				if err := sc.w.writeZeroChunk(); err != nil {
					return
				}
				continue
			}
			for {
				_, err := sc.r.readRecord()
				if errors.Is(err, errZeroChunk) {
					break
				}
				if err != nil {
					return
				}
			}
			if err := sc.w.writeStream([]byte{ReplyTunnel, 'O', 'K', '2'}); err != nil {
				return
			}
			if err := sc.w.writeZeroChunk(); err != nil {
				return
			}
		}
	})

	d, parent := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnshaped,
		Reuse:   true,
	})
	d.pool.disableWarm = true

	c1, err := d.DialContext(context.Background(), "tcp", "tail1.test:80")
	if err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	if _, err := io.ReadFull(c1, one[:]); err != nil || one[0] != 'A' {
		t.Fatalf("c1 got (%q, %v)", one[:], err)
	}
	if err := c1.Close(); err != nil {
		t.Fatal(err)
	}
	waitForPoolState(t, d.pool, func(entries, draining int) bool {
		return entries == 1 && draining == 0
	})

	c2, err := d.DialContext(context.Background(), "tcp", "tail2.test:80")
	if err != nil {
		t.Fatal(err)
	}
	_ = c2.(netproxy.CloseWriter).CloseWrite()
	got, err := io.ReadAll(c2)
	if err != nil || string(got) != "OK2" {
		t.Fatalf("c2 got (%q, %v), want (OK2, nil)", got, err)
	}
	_ = c2.Close()
	if parent.dialCnt.Load() != 1 {
		t.Fatalf("expected 1 reused TCP conn, got %d", parent.dialCnt.Load())
	}
}

func TestReuseDrainAbortOnExcessDataAndTimeout(t *testing.T) {
	t.Run("excess-data", func(t *testing.T) {
		psk := []byte("drain-excess-psk-1234")
		ms := startMockServer(t, Version6, psk, V6ModeUnsafeRaw, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
			if _, err := sc.readRequest(); err != nil {
				return
			}
			_ = sc.w.writeStream([]byte{ReplyTunnel, 'x'})
			for {
				_, err := sc.r.readRecord()
				if errors.Is(err, errZeroChunk) {
					break
				}
				if err != nil {
					return
				}
			}
			// Flood past reuseWaitingDiscardLimit (0x80001).
			_ = sc.w.writeStream(make([]byte, reuseWaitingDiscardLimit+1024))
			_ = sc.w.writeZeroChunk()
		})

		d, _ := newTestDialer(t, ms.ln.Addr().String(), Config{
			Version: Version6,
			PSK:     psk,
			Mode:    V6ModeUnsafeRaw,
			Reuse:   true,
		})
		d.pool.disableWarm = true
		c, err := d.DialContext(context.Background(), "tcp", "excess.test:80")
		if err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			t.Fatal(err)
		}
		s := c.(*reuseConn).s
		_ = c.Close()
		waitForPoolState(t, d.pool, func(entries, draining int) bool {
			return entries == 0 && draining == 0
		})
		if !s.closed.Load() {
			t.Fatal("expected excess-data session to be closed")
		}
	})

	t.Run("timeout", func(t *testing.T) {
		oldTimeout := reuseDrainTimeout
		reuseDrainTimeout = 60 * time.Millisecond
		defer func() { reuseDrainTimeout = oldTimeout }()

		psk := []byte("drain-timeout-psk-123")
		release := make(chan struct{})
		defer close(release)
		ms := startMockServer(t, Version6, psk, V6ModeUnshaped, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
			if _, err := sc.readRequest(); err != nil {
				return
			}
			_ = sc.w.writeStream([]byte{ReplyTunnel, 'x'})
			<-release
		})

		d, _ := newTestDialer(t, ms.ln.Addr().String(), Config{
			Version: Version6,
			PSK:     psk,
			Mode:    V6ModeUnshaped,
			Reuse:   true,
		})
		d.pool.disableWarm = true
		c, err := d.DialContext(context.Background(), "tcp", "stall.test:80")
		if err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			t.Fatal(err)
		}
		s := c.(*reuseConn).s
		closeStart := time.Now()
		_ = c.Close()
		if elapsed := time.Since(closeStart); elapsed > 200*time.Millisecond {
			t.Fatalf("reuseConn.Close blocked for %v, want non-blocking handoff to drain", elapsed)
		}
		waitForPoolState(t, d.pool, func(entries, draining int) bool {
			return entries == 0 && draining == 0
		})
		if !s.closed.Load() {
			t.Fatal("expected timed-out draining session to be closed")
		}
	})
}

func TestReuseDrainCloseAndReopenRace(t *testing.T) {
	oldTimeout := reuseDrainTimeout
	reuseDrainTimeout = 5 * time.Second
	defer func() { reuseDrainTimeout = oldTimeout }()

	psk := []byte("drain-reopen-psk-1234")
	release := make(chan struct{})
	defer close(release)
	ms := startMockServer(t, Version6, psk, V6ModeUnshaped, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		if _, err := sc.readRequest(); err != nil {
			return
		}
		_ = sc.w.writeStream([]byte{ReplyTunnel, 'x'})
		<-release
	})

	d, _ := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnshaped,
		Reuse:   true,
	})
	d.pool.disableWarm = true
	c, err := d.DialContext(context.Background(), "tcp", "reopen-drain.test:80")
	if err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		t.Fatal(err)
	}
	s := c.(*reuseConn).s
	_ = c.Close()
	waitForPoolState(t, d.pool, func(entries, draining int) bool {
		return entries == 0 && draining == 1
	})

	// Reopen must close the active draining session and never let it return.
	if err := d.Connect(); err != nil {
		t.Fatal(err)
	}
	if !s.closed.Load() {
		t.Fatal("expected draining session to be closed on reopen")
	}
	waitForPoolState(t, d.pool, func(entries, draining int) bool {
		return entries == 0 && draining == 0
	})

	// Same for Disconnect().
	c2, err := d.DialContext(context.Background(), "tcp", "close-drain.test:80")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c2, b[:]); err != nil {
		t.Fatal(err)
	}
	s2 := c2.(*reuseConn).s
	_ = c2.Close()
	waitForPoolState(t, d.pool, func(entries, draining int) bool {
		return entries == 0 && draining == 1
	})
	if err := d.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if !s2.closed.Load() {
		t.Fatal("expected draining session to be closed on Disconnect")
	}
	waitForPoolState(t, d.pool, func(entries, draining int) bool {
		return entries == 0 && draining == 0
	})
}

func TestReuseDrainRespectsPoolCapacity(t *testing.T) {
	oldTimeout := reuseDrainTimeout
	reuseDrainTimeout = 5 * time.Second
	defer func() { reuseDrainTimeout = oldTimeout }()

	psk := []byte("drain-capacity-psk-12")
	release := make(chan struct{})
	defer close(release)
	ms := startMockServer(t, Version6, psk, V6ModeUnsafeRaw, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		if _, err := sc.readRequest(); err != nil {
			return
		}
		_ = sc.w.writeStream([]byte{ReplyTunnel, 'x'})
		<-release
	})

	d, _ := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnsafeRaw,
		Reuse:   true,
	})
	d.pool.disableWarm = true
	var conns []net.Conn
	var sessions []*snellSession
	for range reusePoolMaxSize + 3 {
		c, err := d.DialContext(context.Background(), "tcp", "cap.test:80")
		if err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		sessions = append(sessions, c.(*reuseConn).s)
	}
	for _, c := range conns {
		_ = c.Close()
	}
	d.pool.mu.Lock()
	total := len(d.pool.entries) + len(d.pool.draining)
	d.pool.mu.Unlock()
	if total != reusePoolMaxSize {
		t.Fatalf("pool entries+draining = %d, want %d", total, reusePoolMaxSize)
	}
	for i := reusePoolMaxSize; i < len(sessions); i++ {
		if !sessions[i].closed.Load() {
			t.Fatalf("overflow session %d was not closed", i)
		}
	}
	_ = d.Disconnect()
	waitForPoolState(t, d.pool, func(entries, draining int) bool {
		return entries == 0 && draining == 0
	})
}

func TestReuseDrainSkippedWithoutReplyAndWorksAfterCloseWrite(t *testing.T) {
	psk := []byte("drain-edge-psk-123456")
	ms := startMockServer(t, Version6, psk, V6ModeUnshaped, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		for {
			if _, err := sc.readRequest(); err != nil {
				return
			}
			sc.rBuf = nil
			_ = sc.w.writeStream([]byte{ReplyTunnel, 'o', 'k'})
			for {
				_, err := sc.r.readRecord()
				if errors.Is(err, errZeroChunk) {
					break
				}
				if err != nil {
					return
				}
			}
			_ = sc.w.writeZeroChunk()
		}
	})

	d, parent := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnshaped,
		Reuse:   true,
	})
	d.pool.disableWarm = true

	// Closing after sending a request but before reading reply must drain and recycle cleanly.
	c0, err := d.DialContext(context.Background(), "tcp", "noreply.test:80")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c0.Write([]byte("early")); err != nil {
		t.Fatal(err)
	}
	s0 := c0.(*reuseConn).s
	_ = c0.Close()
	waitForPoolState(t, d.pool, func(entries, draining int) bool {
		return entries == 1 && draining == 0
	})
	if s0.closed.Load() {
		t.Fatal("expected session closed before replyRead to drain and return to pool")
	}

	// Explicit CloseWrite() before Close() (without reading EOF) must still drain cleanly.
	c1, err := d.DialContext(context.Background(), "tcp", "aftercw.test:80")
	if err != nil {
		t.Fatal(err)
	}
	var buf [2]byte
	if _, err := io.ReadFull(c1, buf[:]); err != nil || string(buf[:]) != "ok" {
		t.Fatalf("c1 got (%q, %v)", buf[:], err)
	}
	if err := c1.(netproxy.CloseWriter).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	s1 := c1.(*reuseConn).s
	_ = c1.Close()
	waitForPoolState(t, d.pool, func(entries, draining int) bool {
		return entries == 1 && draining == 0
	})
	if s1.closed.Load() {
		t.Fatal("expected c1 session to drain and remain open")
	}

	c2, err := d.DialContext(context.Background(), "tcp", "reused.test:80")
	if err != nil {
		t.Fatal(err)
	}
	_ = c2.(netproxy.CloseWriter).CloseWrite()
	got, err := io.ReadAll(c2)
	if err != nil || string(got) != "ok" {
		t.Fatalf("c2 got (%q, %v)", got, err)
	}
	_ = c2.Close()
	if parent.dialCnt.Load() != 1 {
		t.Fatalf("expected 1 total dial (c0->c1->c2 all reused), got %d", parent.dialCnt.Load())
	}
}

func TestReuseReadyPutNotStarvedByFullDraining(t *testing.T) {
	oldTimeout := reuseDrainTimeout
	reuseDrainTimeout = 5 * time.Second
	defer func() { reuseDrainTimeout = oldTimeout }()

	psk := []byte("drain-starve-psk-1234")
	release := make(chan struct{})
	defer close(release)
	ms := startMockServer(t, Version6, psk, V6ModeUnsafeRaw, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		for {
			req, err := sc.readRequest()
			if err != nil {
				return
			}
			sc.rBuf = nil
			if req.host == "stall.test" {
				_ = sc.w.writeStream([]byte{ReplyTunnel, 's'})
				<-release
				return
			}
			// Ready connection: send ReplyTunnel + zero-chunk immediately.
			_ = sc.w.writeStream([]byte{ReplyTunnel, 'r'})
			_ = sc.w.writeZeroChunk()
			for {
				_, err := sc.r.readRecord()
				if errors.Is(err, errZeroChunk) {
					break
				}
				if err != nil {
					return
				}
			}
		}
	})

	d, parent := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnsafeRaw,
		Reuse:   true,
	})
	d.pool.disableWarm = true

	// Fill draining to reusePoolMaxSize with stalled connections.
	var stalled []net.Conn
	for range reusePoolMaxSize {
		c, err := d.DialContext(context.Background(), "tcp", "stall.test:80")
		if err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			t.Fatal(err)
		}
		stalled = append(stalled, c)
	}
	for _, c := range stalled {
		_ = c.Close()
	}
	waitForPoolState(t, d.pool, func(entries, draining int) bool {
		return entries == 0 && draining == reusePoolMaxSize
	})

	// A ready connection (peerEOF == true) must still enter entries and be reused.
	rc, err := d.DialContext(context.Background(), "tcp", "ready.test:80")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	if err != nil || string(got) != "r" {
		t.Fatalf("rc got (%q, %v), want (r, nil)", got, err)
	}
	if err := rc.Close(); err != nil {
		t.Fatal(err)
	}
	d.pool.mu.Lock()
	entries, draining := len(d.pool.entries), len(d.pool.draining)
	d.pool.mu.Unlock()
	if entries != 1 || draining != reusePoolMaxSize {
		t.Fatalf("pool state got (entries=%d, draining=%d), want (1, %d)", entries, draining, reusePoolMaxSize)
	}

	dialsBefore := parent.dialCnt.Load()
	rc2, err := d.DialContext(context.Background(), "tcp", "ready2.test:80")
	if err != nil {
		t.Fatal(err)
	}
	got2, err := io.ReadAll(rc2)
	if err != nil || string(got2) != "r" {
		t.Fatalf("rc2 got (%q, %v), want (r, nil)", got2, err)
	}
	_ = rc2.Close()
	if parent.dialCnt.Load() != dialsBefore {
		t.Fatalf("expected ready session reuse without new dial: before=%d after=%d", dialsBefore, parent.dialCnt.Load())
	}
	_ = d.Disconnect()
	waitForPoolState(t, d.pool, func(entries, draining int) bool {
		return entries == 0 && draining == 0
	})
}

func TestReusePeerEOFSkipsCloseWriteWhenPoolClosed(t *testing.T) {
	psk := []byte("peereof-closed-psk-12")
	var clientZeroChunks atomic.Int32
	ms := startMockServer(t, Version6, psk, V6ModeUnsafeRaw, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		if _, err := sc.readRequest(); err != nil {
			return
		}
		_ = sc.w.writeStream([]byte{ReplyTunnel, 'o', 'k'})
		_ = sc.w.writeZeroChunk()
		for {
			_, err := sc.r.readRecord()
			if errors.Is(err, errZeroChunk) {
				clientZeroChunks.Add(1)
				return
			}
			if err != nil {
				return
			}
		}
	})

	d, _ := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnsafeRaw,
		Reuse:   true,
	})
	c, err := d.DialContext(context.Background(), "tcp", "closedpool.test:80")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "ok" {
		t.Fatalf("got (%q, %v), want (ok, nil)", got, err)
	}
	// Disconnect before closing c: c.Close() must skip closeWrite and close immediately.
	if err := d.Disconnect(); err != nil {
		t.Fatal(err)
	}
	s := c.(*reuseConn).s
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if !s.closed.Load() {
		t.Fatal("expected session to be closed")
	}
	if clientZeroChunks.Load() != 0 {
		t.Fatalf("expected 0 zero-chunks sent after pool closed, got %d", clientZeroChunks.Load())
	}
}

func TestReusePoolGenerationRejectsPreReopenActiveConns(t *testing.T) {
	psk := []byte("pool-gen-psk-12345678")
	ms := startMockServer(t, Version6, psk, V6ModeUnshaped, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		req, err := sc.readRequest()
		if err != nil {
			return
		}
		if req.host == "eof.test" {
			_ = sc.w.writeStream([]byte{ReplyTunnel, 'e'})
			_ = sc.w.writeZeroChunk()
			return
		}
		_ = sc.w.writeStream([]byte{ReplyTunnel, 'd'})
		for {
			_, err := sc.r.readRecord()
			if errors.Is(err, errZeroChunk) {
				break
			}
			if err != nil {
				return
			}
		}
		_ = sc.w.writeZeroChunk()
	})

	d, _ := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnshaped,
		Reuse:   true,
	})

	// Dial both a peerEOF conn and a non-EOF (drain) conn before Connect()/reopen().
	cEOF, err := d.DialContext(context.Background(), "tcp", "eof.test:80")
	if err != nil {
		t.Fatal(err)
	}
	cDrain, err := d.DialContext(context.Background(), "tcp", "drain.test:80")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(cEOF); err != nil || string(got) != "e" {
		t.Fatalf("cEOF got (%q, %v)", got, err)
	}
	var one [1]byte
	if _, err := io.ReadFull(cDrain, one[:]); err != nil || one[0] != 'd' {
		t.Fatalf("cDrain got (%q, %v)", one[:], err)
	}

	// Reopen bumps pool generation even though pool was never closed.
	if err := d.Connect(); err != nil {
		t.Fatal(err)
	}

	sEOF := cEOF.(*reuseConn).s
	sDrain := cDrain.(*reuseConn).s
	_ = cEOF.Close()
	_ = cDrain.Close()

	if !sEOF.closed.Load() {
		t.Fatal("expected pre-reopen peerEOF session to be closed instead of pooled")
	}
	if !sDrain.closed.Load() {
		t.Fatal("expected pre-reopen drain session to be closed instead of draining")
	}
	d.pool.mu.Lock()
	entries, draining := len(d.pool.entries), len(d.pool.draining)
	d.pool.mu.Unlock()
	if entries != 0 || draining != 0 {
		t.Fatalf("expected empty pool after closing pre-reopen conns, got entries=%d draining=%d", entries, draining)
	}
}

func TestCoalescedConnectFirstWriteAndServerSpeaksFirst(t *testing.T) {
	cases := []struct {
		name    string
		version int
		psk     string
		mode    V6Mode
	}{
		{"v4", Version4, "coalesce-v4-psk", V6ModeDefault},
		{"v6-default", Version6, "coalesce-v6-def-1234", V6ModeDefault},
		{"v6-unshaped", Version6, "coalesce-v6-unsh-123", V6ModeUnshaped},
		{"v6-unsafe-raw", Version6, "coalesce-v6-raw-1234", V6ModeUnsafeRaw},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, reuse := range []bool{false, true} {
				var firstBody atomic.Value
				ms := startMockServer(t, tc.version, []byte(tc.psk), tc.mode, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
					for {
						req, err := sc.readRequest()
						if err != nil {
							return
						}
						if req.host == "banner.test" {
							_ = sc.w.writeStream([]byte{ReplyTunnel, 'S', 'S', 'H'})
							for {
								_, err := sc.r.readRecord()
								if errors.Is(err, errZeroChunk) {
									break
								}
								if err != nil {
									return
								}
							}
							_ = sc.w.writeZeroChunk()
							if req.cmd != CommandConnectV2 {
								return
							}
							continue
						}
						// Capture whatever was coalesced in the very first record.
						firstBody.Store(string(sc.rBuf))
						var body bytes.Buffer
						body.Write(sc.rBuf)
						sc.rBuf = nil
						for {
							rec, err := sc.r.readRecord()
							if errors.Is(err, errZeroChunk) {
								break
							}
							if err != nil {
								return
							}
							body.Write(rec)
						}
						_ = sc.w.writeStream(append([]byte{ReplyTunnel}, body.Bytes()...))
						_ = sc.w.writeZeroChunk()
						if req.cmd != CommandConnectV2 {
							return
						}
					}
				})

				var cc *writeCountingConn
				parent := &fakeNetDialer{
					addr: ms.ln.Addr().String(),
					dialHook: func(ctx context.Context, network, addr string) (net.Conn, error) {
						var nd net.Dialer
						c, err := nd.DialContext(ctx, network, addr)
						if err != nil {
							return nil, err
						}
						cc = &writeCountingConn{Conn: c}
						return cc, nil
					},
				}
				dl, err := NewDialer(parent, protocol.Header{
					ProxyAddress: ms.ln.Addr().String(),
					Feature1: &Config{
						Version: tc.version,
						PSK:     []byte(tc.psk),
						Mode:    tc.mode,
						Reuse:   reuse,
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				if reuse {
					dl.(*Dialer).pool.disableWarm = true
				}
				defer dl.Disconnect()

				c, err := dl.DialContext(context.Background(), "tcp", "echo.test:443")
				if err != nil {
					t.Fatalf("reuse=%v DialContext: %v", reuse, err)
				}
				defer c.Close()
				if got := cc.writes.Load(); got != 0 {
					t.Fatalf("reuse=%v DialContext performed %d writes, want 0", reuse, got)
				}
				payload := []byte("client-hello-payload")
				if _, err := c.Write(payload); err != nil {
					t.Fatalf("reuse=%v Write: %v", reuse, err)
				}
				if got := cc.writes.Load(); got != 1 {
					t.Fatalf("reuse=%v first Write performed %d underlying writes, want 1", reuse, got)
				}
				if err := c.(netproxy.CloseWriter).CloseWrite(); err != nil {
					t.Fatalf("reuse=%v CloseWrite: %v", reuse, err)
				}
				got, err := io.ReadAll(c)
				if err != nil || !bytes.Equal(got, payload) {
					t.Fatalf("reuse=%v echo got (%q, %v), want %q", reuse, got, err, payload)
				}
				if fb, _ := firstBody.Load().(string); fb != string(payload) {
					t.Fatalf("reuse=%v coalesced first record payload = %q, want %q", reuse, fb, payload)
				}
				_ = c.Close()

				// Server-speaks-first: Read without prior Write must flush connect header.
				bc, err := dl.DialContext(context.Background(), "tcp", "banner.test:22")
				if err != nil {
					t.Fatalf("reuse=%v banner dial: %v", reuse, err)
				}
				var banner [3]byte
				if _, err := io.ReadFull(bc, banner[:]); err != nil || string(banner[:]) != "SSH" {
					t.Fatalf("reuse=%v banner got (%q, %v), want SSH", reuse, banner[:], err)
				}
				_ = bc.(netproxy.CloseWriter).CloseWrite()
				_, _ = io.ReadAll(bc)
				_ = bc.Close()
			}
		})
	}
}

func TestReuseRaceLoserSetDeadlineCloseDrainsAndReuses(t *testing.T) {
	cases := []struct {
		name    string
		version int
		psk     string
		mode    V6Mode
	}{
		{"v4", Version4, "race-loser-v4-psk", V6ModeDefault},
		{"v6-default", Version6, "race-loser-v6-def-1234", V6ModeDefault},
		{"v6-unshaped", Version6, "race-loser-v6-unsh-123", V6ModeUnshaped},
		{"v6-unsafe-raw", Version6, "race-loser-v6-raw-1234", V6ModeUnsafeRaw},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reqReady := make(chan struct{}, 1)
			releaseReply := make(chan struct{})
			ms := startMockServer(t, tc.version, []byte(tc.psk), tc.mode, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
				reqIdx := 0
				for {
					_, err := sc.readRequest()
					if err != nil {
						return
					}
					sc.rBuf = nil
					reqIdx++
					if reqIdx == 1 {
						select {
						case reqReady <- struct{}{}:
						default:
						}
						<-releaseReply
						if err := sc.w.writeStream([]byte{ReplyTunnel, 'S', 'H'}); err != nil {
							return
						}
						for {
							_, err := sc.r.readRecord()
							if errors.Is(err, errZeroChunk) {
								break
							}
							if err != nil {
								return
							}
						}
						_ = sc.w.writeZeroChunk()
						continue
					}
					for {
						_, err := sc.r.readRecord()
						if errors.Is(err, errZeroChunk) {
							break
						}
						if err != nil {
							return
						}
					}
					_ = sc.w.writeStream([]byte{ReplyTunnel, 'O', 'K'})
					_ = sc.w.writeZeroChunk()
				}
			})

			d, parent := newTestDialer(t, ms.ln.Addr().String(), Config{
				Version: tc.version,
				PSK:     []byte(tc.psk),
				Mode:    tc.mode,
				Reuse:   true,
			})
			d.pool.disableWarm = true

			c1, err := d.DialContext(context.Background(), "tcp", "race.test:443")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c1.Write([]byte("client-hello")); err != nil {
				t.Fatal(err)
			}
			<-reqReady

			readErrCh := make(chan error, 1)
			go func() {
				var buf [64]byte
				_, rerr := c1.Read(buf[:])
				readErrCh <- rerr
			}()
			time.Sleep(20 * time.Millisecond)

			// Simulate exact dialAndRaceTLS loser cancellation.
			_ = c1.SetDeadline(time.Now())
			_ = c1.Close()

			select {
			case rerr := <-readErrCh:
				if !isTimeoutErr(rerr) && !errors.Is(rerr, net.ErrClosed) {
					t.Fatalf("expected timeout or closed error on interrupted Read, got %v", rerr)
				}
			case <-time.After(time.Second):
				t.Fatal("interrupted Read did not unblock promptly")
			}

			// Now let server finish replying to the losing TLS request.
			close(releaseReply)
			waitForPoolState(t, d.pool, func(entries, draining int) bool {
				return entries == 1 && draining == 0
			})
			if c1.(*reuseConn).s.closed.Load() {
				t.Fatal("expected race-loser session to drain and stay open")
			}

			c2, err := d.DialContext(context.Background(), "tcp", "after-race.test:443")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c2.Write([]byte("dns")); err != nil {
				t.Fatal(err)
			}
			_ = c2.(netproxy.CloseWriter).CloseWrite()
			got, err := io.ReadAll(c2)
			if err != nil || string(got) != "OK" {
				t.Fatalf("c2 got (%q, %v), want (OK, nil)", got, err)
			}
			_ = c2.Close()
			if parent.dialCnt.Load() != 1 {
				t.Fatalf("expected 1 reused TCP conn after race loser drain, got %d", parent.dialCnt.Load())
			}
		})
	}
}

func TestReadTimeoutMidRecordResumesCleanly(t *testing.T) {
	cases := []struct {
		name    string
		version int
		psk     string
		mode    V6Mode
	}{
		{"v4", Version4, "drip-v4-psk", V6ModeDefault},
		{"v6-default", Version6, "drip-v6-def-12345", V6ModeDefault},
		{"v6-unshaped", Version6, "drip-v6-unsh-1234", V6ModeUnshaped},
		{"v6-unsafe-raw", Version6, "drip-v6-raw-12345", V6ModeUnsafeRaw},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			payload := bytes.Repeat([]byte("R"), 64)

			srvDone := make(chan struct{})
			go func() {
				defer close(srvDone)
				rawConn, err := ln.Accept()
				if err != nil {
					return
				}
				defer rawConn.Close()
				dc := &dripConn{Conn: rawConn}
				dc.drip.Store(true)
				sc := newServerCodec(dc, tc.version, []byte(tc.psk), tc.mode)
				defer sc.release()

				// Read first request.
				if _, err := sc.readRequest(); err != nil {
					return
				}
				sc.rBuf = nil

				// Drip reply + zero-chunk directly through sc.w so salt/nonce/seq stay intact.
				_ = sc.w.writeStream(append([]byte{ReplyTunnel}, payload...))
				_ = sc.w.writeZeroChunk()
				dc.drip.Store(false)

				// Drain client zero-chunk and serve a second reused request normally.
				for {
					_, err := sc.r.readRecord()
					if errors.Is(err, errZeroChunk) {
						break
					}
					if err != nil {
						return
					}
				}
				if _, err := sc.readRequest(); err != nil {
					return
				}
				sc.rBuf = nil
				for {
					_, err := sc.r.readRecord()
					if errors.Is(err, errZeroChunk) {
						break
					}
					if err != nil {
						return
					}
				}
				_ = sc.w.writeStream([]byte{ReplyTunnel, '2'})
				_ = sc.w.writeZeroChunk()
			}()

			d, parent := newTestDialer(t, ln.Addr().String(), Config{
				Version: tc.version,
				PSK:     []byte(tc.psk),
				Mode:    tc.mode,
				Reuse:   true,
			})
			d.pool.disableWarm = true

			c1, err := d.DialContext(context.Background(), "tcp", "drip.test:80")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c1.Write([]byte("go")); err != nil {
				t.Fatal(err)
			}
			var got []byte
			var tmpBuf [16]byte
			timeouts := 0
			for {
				_ = c1.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
				n, rerr := c1.Read(tmpBuf[:])
				if n > 0 {
					got = append(got, tmpBuf[:n]...)
				}
				if rerr == nil {
					continue
				}
				if isTimeoutErr(rerr) {
					timeouts++
					continue
				}
				if errors.Is(rerr, io.EOF) {
					break
				}
				t.Fatalf("unexpected read error: %v", rerr)
			}
			_ = c1.SetReadDeadline(time.Time{})
			if !bytes.Equal(got, payload) {
				t.Fatalf("got %d bytes, want %d bytes", len(got), len(payload))
			}
			if timeouts == 0 {
				t.Log("warning: no timeouts triggered during drip test")
			}
			_ = c1.Close()

			c2, err := d.DialContext(context.Background(), "tcp", "after-drip.test:80")
			if err != nil {
				t.Fatal(err)
			}
			_ = c2.(netproxy.CloseWriter).CloseWrite()
			got2, err := io.ReadAll(c2)
			if err != nil || string(got2) != "2" {
				t.Fatalf("c2 got (%q, %v), want (2, nil)", got2, err)
			}
			_ = c2.Close()
			if parent.dialCnt.Load() != 1 {
				t.Fatalf("expected 1 reused TCP conn after mid-record timeouts, got %d", parent.dialCnt.Load())
			}
			<-srvDone
		})
	}
}

type dripConn struct {
	net.Conn
	drip atomic.Bool
}

func (d *dripConn) Write(p []byte) (int, error) {
	if !d.drip.Load() {
		return d.Conn.Write(p)
	}
	written := 0
	for written < len(p) {
		end := min(written+5, len(p))
		n, err := d.Conn.Write(p[written:end])
		written += n
		if err != nil {
			return written, err
		}
		time.Sleep(1 * time.Millisecond)
	}
	return written, nil
}

func TestReuseUnusedCloseReturnsImmediatelyAndPeerFINDetected(t *testing.T) {
	psk := []byte("unused-fin-psk-12345")
	ms := startMockServer(t, Version6, psk, V6ModeUnshaped, func(conn net.Conn, sc *serverCodec, _ *mockServer) {
		if _, err := sc.readRequest(); err != nil {
			return
		}
		sc.rBuf = nil
		_ = sc.w.writeStream([]byte{ReplyTunnel, 'o', 'k'})
		_ = sc.w.writeZeroChunk()
		for {
			_, err := sc.r.readRecord()
			if errors.Is(err, errZeroChunk) {
				break
			}
			if err != nil {
				return
			}
		}
		// Return to close the TCP conn (peer FIN while idle in client pool).
		_ = conn.Close()
	})

	d, parent := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnshaped,
		Reuse:   true,
	})
	d.pool.disableWarm = true

	// Unused DialContext -> Close() returns to pool with 0 wire writes.
	c0, err := d.DialContext(context.Background(), "tcp", "unused.test:80")
	if err != nil {
		t.Fatal(err)
	}
	if err := c0.Close(); err != nil {
		t.Fatal(err)
	}
	waitForPoolState(t, d.pool, func(entries, draining int) bool {
		return entries == 1 && draining == 0
	})

	// Next borrower reuses that exact conn.
	c1, err := d.DialContext(context.Background(), "tcp", "use.test:80")
	if err != nil {
		t.Fatal(err)
	}
	got1, err := io.ReadAll(c1)
	if err != nil || string(got1) != "ok" {
		t.Fatalf("c1 got (%q, %v)", got1, err)
	}
	_ = c1.Close()
	if parent.dialCnt.Load() != 1 {
		t.Fatalf("expected 1 dial after unused close reuse, got %d", parent.dialCnt.Load())
	}

	// Wait for server FIN to arrive in client socket buffer.
	time.Sleep(50 * time.Millisecond)

	// Next DialContext must detect peer FIN via MSG_PEEK and dial a fresh conn transparently.
	c2, err := d.DialContext(context.Background(), "tcp", "after-fin.test:80")
	if err != nil {
		t.Fatal(err)
	}
	got2, err := io.ReadAll(c2)
	if err != nil || string(got2) != "ok" {
		t.Fatalf("c2 got (%q, %v)", got2, err)
	}
	_ = c2.Close()
	if parent.dialCnt.Load() != 2 {
		t.Fatalf("expected 2 dials after peer FIN detection, got %d", parent.dialCnt.Load())
	}
}

func TestReuseDrainReplyErrorBeforeReplyClosesSession(t *testing.T) {
	psk := []byte("reply-err-drain-psk-1")
	release := make(chan struct{})
	ms := startMockServer(t, Version6, psk, V6ModeUnshaped, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		if _, err := sc.readRequest(); err != nil {
			return
		}
		<-release
		msg := "refused"
		reply := append([]byte{ReplyError, 0x65, byte(len(msg))}, msg...)
		_ = sc.w.writeStream(reply)
	})

	d, _ := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnshaped,
		Reuse:   true,
	})
	d.pool.disableWarm = true
	c, err := d.DialContext(context.Background(), "tcp", "err.test:80")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	s := c.(*reuseConn).s
	_ = c.Close()
	close(release)
	waitForPoolState(t, d.pool, func(entries, draining int) bool {
		return entries == 0 && draining == 0
	})
	if !s.closed.Load() {
		t.Fatal("expected session receiving ReplyError during drain to be closed")
	}
}

func TestReusePoolConfigurableMaxIdle(t *testing.T) {
	psk := []byte("max-idle-psk-12345678")
	if _, err := NewDialer(&fakeNetDialer{}, protocol.Header{
		ProxyAddress: "127.0.0.1:1",
		Feature1: &Config{
			Version: Version6,
			PSK:     psk,
			Reuse:   true,
			MaxIdle: -1,
		},
	}); err == nil {
		t.Fatal("expected negative MaxIdle to fail NewDialer")
	}
	if _, err := NewDialer(&fakeNetDialer{}, protocol.Header{
		ProxyAddress: "127.0.0.1:1",
		Feature1: &Config{
			Version: Version6,
			PSK:     psk,
			Reuse:   true,
			MaxIdle: MaxReusePoolIdle + 1,
		},
	}); err == nil {
		t.Fatal("expected oversized MaxIdle to fail NewDialer")
	}

	ms := startMockServer(t, Version6, psk, V6ModeUnsafeRaw, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		if _, err := sc.readRequest(); err != nil {
			return
		}
		sc.rBuf = nil
		_ = sc.w.writeStream([]byte{ReplyTunnel, 'o', 'k'})
		_ = sc.w.writeZeroChunk()
		for {
			_, err := sc.r.readRecord()
			if errors.Is(err, errZeroChunk) {
				break
			}
			if err != nil {
				return
			}
		}
	})

	d, _ := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnsafeRaw,
		Reuse:   true,
		MaxIdle: 3,
	})
	d.pool.disableWarm = true

	var conns []net.Conn
	for range 8 {
		c, err := d.DialContext(context.Background(), "tcp", "burst.test:80")
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	sessions := make([]*snellSession, len(conns))
	for i, c := range conns {
		sessions[i] = c.(*reuseConn).s
		if _, err := io.ReadAll(c); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range conns {
		_ = c.Close()
	}
	d.pool.mu.Lock()
	entries := len(d.pool.entries)
	d.pool.mu.Unlock()
	if entries != 3 {
		t.Fatalf("pool entries = %d, want 3", entries)
	}
	closed := 0
	for _, s := range sessions {
		if s.closed.Load() {
			closed++
		}
	}
	if closed != 5 {
		t.Fatalf("closed sessions = %d, want 5", closed)
	}
}

func TestReuseDrainCappedIndependentlyOfLargeMaxIdle(t *testing.T) {
	oldTimeout := reuseDrainTimeout
	reuseDrainTimeout = 5 * time.Second
	defer func() { reuseDrainTimeout = oldTimeout }()

	psk := []byte("drain-cap-large-idle1")
	release := make(chan struct{})
	defer close(release)
	ms := startMockServer(t, Version6, psk, V6ModeUnsafeRaw, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		if _, err := sc.readRequest(); err != nil {
			return
		}
		_ = sc.w.writeStream([]byte{ReplyTunnel, 'x'})
		<-release
	})

	d, _ := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnsafeRaw,
		Reuse:   true,
		MaxIdle: reusePoolMaxDraining + 16,
	})

	total := reusePoolMaxDraining + 4
	conns := make([]net.Conn, 0, total)
	sessions := make([]*snellSession, 0, total)
	for range total {
		c, err := d.DialContext(context.Background(), "tcp", "cap-drain.test:80")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte("q")); err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		sessions = append(sessions, c.(*reuseConn).s)
	}
	for _, c := range conns {
		_ = c.Close()
	}
	d.pool.mu.Lock()
	draining := len(d.pool.draining)
	d.pool.mu.Unlock()
	if draining != reusePoolMaxDraining {
		t.Fatalf("draining = %d, want %d", draining, reusePoolMaxDraining)
	}
	for i := reusePoolMaxDraining; i < total; i++ {
		if !sessions[i].closed.Load() {
			t.Fatalf("overflow draining session %d was not closed", i)
		}
	}
	_ = d.Disconnect()
	waitForPoolState(t, d.pool, func(entries, draining int) bool {
		return entries == 0 && draining == 0
	})
}

func TestReplyErrorTruncatedZeroChunkAndCleanEOFBeforeReply(t *testing.T) {
	t.Run("truncated-reply-error-zero-chunk", func(t *testing.T) {
		psk := []byte("trunc-err-zc-psk-1234")
		ms := startMockServer(t, Version6, psk, V6ModeUnshaped, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
			if _, err := sc.readRequest(); err != nil {
				return
			}
			// Send truncated ReplyError opcode followed by zero-chunk.
			_ = sc.w.writeStream([]byte{ReplyError})
			_ = sc.w.writeZeroChunk()
		})

		d, _ := newTestDialer(t, ms.ln.Addr().String(), Config{
			Version: Version6,
			PSK:     psk,
			Mode:    V6ModeUnshaped,
			Reuse:   true,
		})
		d.pool.disableWarm = true
		c, err := d.DialContext(context.Background(), "tcp", "trunc.test:80")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte("hi")); err != nil {
			t.Fatal(err)
		}
		s := c.(*reuseConn).s
		var buf [16]byte
		if _, err := c.Read(buf[:]); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("truncated ReplyError+zeroChunk err = %v, want ErrUnexpectedEOF", err)
		}
		_ = c.Close()
		if !s.closed.Load() {
			t.Fatal("expected poisoned session to be closed instead of pooled")
		}
		d.pool.mu.Lock()
		entries, draining := len(d.pool.entries), len(d.pool.draining)
		d.pool.mu.Unlock()
		if entries != 0 || draining != 0 {
			t.Fatalf("poisoned session entered pool: entries=%d draining=%d", entries, draining)
		}
	})

	t.Run("clean-eof-before-reply", func(t *testing.T) {
		psk := []byte("clean-eof-reply-psk12")
		ms := startMockServer(t, Version6, psk, V6ModeUnshaped, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
			if _, err := sc.readRequest(); err != nil {
				return
			}
			// Close cleanly at record boundary without sending ReplyTunnel.
		})

		for _, reuse := range []bool{false, true} {
			d, _ := newTestDialer(t, ms.ln.Addr().String(), Config{
				Version: Version6,
				PSK:     psk,
				Mode:    V6ModeUnshaped,
				Reuse:   reuse,
			})
			if reuse {
				d.pool.disableWarm = true
			}
			c, err := d.DialContext(context.Background(), "tcp", "eof.test:80")
			if err != nil {
				t.Fatalf("reuse=%v dial: %v", reuse, err)
			}
			if _, err := c.Write([]byte("hi")); err != nil {
				t.Fatalf("reuse=%v write: %v", reuse, err)
			}
			var buf [16]byte
			if _, err := c.Read(buf[:]); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("reuse=%v clean EOF before reply err = %v, want ErrUnexpectedEOF", reuse, err)
			}
			_ = c.Close()
			if reuse {
				d.pool.mu.Lock()
				entries, draining := len(d.pool.entries), len(d.pool.draining)
				d.pool.mu.Unlock()
				if entries != 0 || draining != 0 {
					t.Fatalf("early-EOF session entered pool: entries=%d draining=%d", entries, draining)
				}
			}
		}
	})
}

func TestReuseConnSetDeadlineConcurrentWithCloseDoesNotStrandRead(t *testing.T) {
	psk := []byte("deadline-close-race12")
	release := make(chan struct{})
	defer close(release)
	ms := startMockServer(t, Version6, psk, V6ModeUnshaped, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		if _, err := sc.readRequest(); err != nil {
			return
		}
		<-release
	})

	d, _ := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnshaped,
		Reuse:   true,
	})

	for range 20 {
		c, err := d.DialContext(context.Background(), "tcp", "race-dl.test:80")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			var buf [32]byte
			_, _ = c.Read(buf[:])
		}()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for {
				if err := c.SetReadDeadline(time.Now().Add(time.Hour)); err != nil {
					return
				}
				if err := c.SetDeadline(time.Time{}); err != nil {
					return
				}
				runtime.Gosched()
			}
		}()
		go func() {
			defer wg.Done()
			time.Sleep(1 * time.Millisecond)
			_ = c.Close()
		}()
		wg.Wait()
		select {
		case <-readDone:
		case <-time.After(2 * time.Second):
			t.Fatal("in-flight Read remained stranded after concurrent SetDeadline and Close")
		}
	}
	_ = d.Disconnect()
	waitForPoolState(t, d.pool, func(entries, draining int) bool {
		return entries == 0 && draining == 0
	})
}

func TestReuseWarmsOneIdleWhenPoolBecomesEmpty(t *testing.T) {
	cases := []struct {
		name    string
		version int
		psk     string
		mode    V6Mode
	}{
		{"v4", Version4, "warm-v4-psk", V6ModeDefault},
		{"v6-default", Version6, "warm-v6-def-12345", V6ModeDefault},
		{"v6-unshaped", Version6, "warm-v6-unsh-1234", V6ModeUnshaped},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ms := startMockServer(t, tc.version, []byte(tc.psk), tc.mode, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
				for {
					if _, err := sc.readRequest(); err != nil {
						return
					}
					var body bytes.Buffer
					body.Write(sc.rBuf)
					sc.rBuf = nil
					for {
						rec, err := sc.r.readRecord()
						if errors.Is(err, errZeroChunk) {
							break
						}
						if err != nil {
							return
						}
						body.Write(rec)
					}
					_ = sc.w.writeStream(append([]byte{ReplyTunnel}, body.Bytes()...))
					_ = sc.w.writeZeroChunk()
				}
			})

			d, parent := newTestDialer(t, ms.ln.Addr().String(), Config{
				Version: tc.version,
				PSK:     []byte(tc.psk),
				Mode:    tc.mode,
				Reuse:   true,
			})

			// Cold dial 1 on empty pool must asynchronously warm 1 idle spare.
			c1, err := d.DialContext(context.Background(), "tcp", "w1.test:443")
			if err != nil {
				t.Fatal(err)
			}
			waitForPoolState(t, d.pool, func(entries, draining int) bool {
				return entries == 1 && draining == 0
			})
			if got := parent.dialCnt.Load(); got != 2 {
				t.Fatalf("after cold dial 1 + warm spare, dialCnt = %d, want 2", got)
			}

			// Concurrent c2 warm-hits the last spare (pool becomes empty) -> warms 1 new spare (dial 3).
			c2, err := d.DialContext(context.Background(), "tcp", "w2.test:443")
			if err != nil {
				t.Fatal(err)
			}
			waitForPoolState(t, d.pool, func(entries, draining int) bool {
				return entries == 1 && draining == 0
			})
			if got := parent.dialCnt.Load(); got != 3 {
				t.Fatalf("after c2 warm hit emptied pool + warm spare, dialCnt = %d, want 3", got)
			}

			// Concurrent c3 warm-hits that spare (pool becomes empty) -> warms 1 more spare (dial 4).
			c3, err := d.DialContext(context.Background(), "tcp", "w3.test:443")
			if err != nil {
				t.Fatal(err)
			}
			waitForPoolState(t, d.pool, func(entries, draining int) bool {
				return entries == 1 && draining == 0
			})
			if got := parent.dialCnt.Load(); got != 4 {
				t.Fatalf("after c3 warm hit emptied pool + warm spare, dialCnt = %d, want 4", got)
			}

			exchangeAndClose := func(idx int, c net.Conn) {
				t.Helper()
				msg := []byte("msg-" + string(rune('1'+idx)))
				if _, err := c.Write(msg); err != nil {
					t.Fatalf("c%d write: %v", idx+1, err)
				}
				if err := c.(netproxy.CloseWriter).CloseWrite(); err != nil {
					t.Fatalf("c%d closewrite: %v", idx+1, err)
				}
				got, err := io.ReadAll(c)
				if err != nil || !bytes.Equal(got, msg) {
					t.Fatalf("c%d got (%q, %v), want %q", idx+1, got, err, msg)
				}
				if err := c.Close(); err != nil {
					t.Fatalf("c%d close: %v", idx+1, err)
				}
			}

			// Return c1 to the pool so entries becomes [spare, c1] (2 idle).
			exchangeAndClose(0, c1)
			waitForPoolState(t, d.pool, func(entries, draining int) bool {
				return entries == 2 && draining == 0
			})

			// Warm-hitting c4 leaves 1 idle spare in pool -> must NOT spawn an extra warm dial.
			c4, err := d.DialContext(context.Background(), "tcp", "w4.test:443")
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(25 * time.Millisecond)
			if got := parent.dialCnt.Load(); got != 4 {
				t.Fatalf("warm hit with idle remaining must not trigger extra dial: dialCnt = %d, want 4", got)
			}
			d.pool.mu.Lock()
			idleAfterC4 := len(d.pool.entries)
			d.pool.mu.Unlock()
			if idleAfterC4 != 1 {
				t.Fatalf("entries after c4 warm hit = %d, want 1", idleAfterC4)
			}

			// Verify c2, c3, c4 exchange data cleanly and all 4 sessions end up pooled.
			for i, c := range []net.Conn{c2, c3, c4} {
				exchangeAndClose(i+1, c)
			}
			waitForPoolState(t, d.pool, func(entries, draining int) bool {
				return entries == 4 && draining == 0
			})
			if got := parent.dialCnt.Load(); got != 4 {
				t.Fatalf("final dialCnt = %d, want 4", got)
			}
		})
	}
}

func TestReuseColdDialWarmSingleFlightUnderBurst(t *testing.T) {
	type fgDialKey struct{}
	psk := []byte("warm-burst-psk-123456")
	ms := startMockServer(t, Version6, psk, V6ModeUnsafeRaw, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		if _, err := sc.readRequest(); err != nil {
			return
		}
		_ = sc.w.writeStream([]byte{ReplyTunnel, 'x'})
		_ = sc.w.writeZeroChunk()
	})

	gateWarm := make(chan struct{})
	warmStarted := make(chan struct{}, 8)
	const burst = 6
	parent := &fakeNetDialer{
		addr: ms.ln.Addr().String(),
		dialHook: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var nd net.Dialer
			// Background warm dials derive from pool.ctx and do not carry fgDialKey.
			if ctx.Value(fgDialKey{}) == nil {
				warmStarted <- struct{}{}
				select {
				case <-gateWarm:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return nd.DialContext(ctx, network, addr)
		},
	}
	dl, err := NewDialer(parent, protocol.Header{
		ProxyAddress: ms.ln.Addr().String(),
		Feature1: &Config{
			Version: Version6,
			PSK:     psk,
			Mode:    V6ModeUnsafeRaw,
			Reuse:   true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sd := dl.(*Dialer)
	t.Cleanup(func() { _ = sd.Disconnect() })

	fgCtx := context.WithValue(context.Background(), fgDialKey{}, true)
	conns := make([]net.Conn, burst)
	for i := range burst {
		c, err := sd.DialContext(fgCtx, "tcp", "burst-warm.test:80")
		if err != nil {
			t.Fatal(err)
		}
		conns[i] = c
	}
	select {
	case <-warmStarted:
	case <-time.After(time.Second):
		t.Fatal("expected single-flight warm dial to start")
	}
	// Give any erroneously spawned duplicate warm dials time to show up.
	time.Sleep(30 * time.Millisecond)
	if got := parent.dialCnt.Load(); got != burst+1 {
		t.Fatalf("expected exactly %d dials (%d foreground + 1 single-flight warm), got %d", burst+1, burst, got)
	}
	close(gateWarm)
	waitForPoolState(t, sd.pool, func(entries, draining int) bool {
		return entries == 1 && draining == 0
	})
	for _, c := range conns {
		_ = c.Close()
	}
}

func TestReuseColdDialWarmCancelledOnDisconnectAndReopen(t *testing.T) {
	psk := []byte("warm-cancel-psk-12345")
	ms := startMockServer(t, Version6, psk, V6ModeUnsafeRaw, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		_, _ = sc.readRequest()
	})

	warmStarted := make(chan struct{}, 4)
	warmCanceled := make(chan struct{}, 4)
	var call atomic.Int32
	parent := &fakeNetDialer{
		addr: ms.ln.Addr().String(),
		dialHook: func(ctx context.Context, network, addr string) (net.Conn, error) {
			n := call.Add(1)
			// Odd calls (1, 3) are foreground cold dials; even calls (2, 4) are background warm dials.
			if n%2 == 0 {
				warmStarted <- struct{}{}
				<-ctx.Done()
				warmCanceled <- struct{}{}
				return nil, ctx.Err()
			}
			var nd net.Dialer
			return nd.DialContext(ctx, network, addr)
		},
	}
	dl, err := NewDialer(parent, protocol.Header{
		ProxyAddress: ms.ln.Addr().String(),
		Feature1: &Config{
			Version: Version6,
			PSK:     psk,
			Mode:    V6ModeUnsafeRaw,
			Reuse:   true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sd := dl.(*Dialer)
	t.Cleanup(func() { _ = sd.Disconnect() })

	// 1. Reopen via Connect() must cancel in-flight warm dial.
	c1, err := sd.DialContext(context.Background(), "tcp", "reopen.test:80")
	if err != nil {
		t.Fatal(err)
	}
	<-warmStarted
	if err := sd.Connect(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-warmCanceled:
	case <-time.After(time.Second):
		t.Fatal("in-flight warm dial was not cancelled by Connect()/reopen()")
	}
	_ = c1.Close()

	// 2. Disconnect() must cancel in-flight warm dial and leave pool empty.
	c2, err := sd.DialContext(context.Background(), "tcp", "disc.test:80")
	if err != nil {
		t.Fatal(err)
	}
	<-warmStarted
	if err := sd.Disconnect(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-warmCanceled:
	case <-time.After(time.Second):
		t.Fatal("in-flight warm dial was not cancelled by Disconnect()")
	}
	_ = c2.Close()

	sd.pool.mu.Lock()
	entries, warming := len(sd.pool.entries), sd.pool.warming
	sd.pool.mu.Unlock()
	if entries != 0 || warming {
		t.Fatalf("after Disconnect got entries=%d warming=%v, want 0 false", entries, warming)
	}
}

func TestReuseColdDialWarmSkippedOnErrorAndNonReuse(t *testing.T) {
	psk := []byte("warm-skip-psk-1234567")

	// 1. Failed foreground cold dial must NOT trigger warm dial.
	failErr := errors.New("dial boom")
	parentFail := &fakeNetDialer{
		dialHook: func(context.Context, string, string) (net.Conn, error) {
			return nil, failErr
		},
	}
	dlFail, err := NewDialer(parentFail, protocol.Header{
		ProxyAddress: "127.0.0.1:1",
		Feature1: &Config{
			Version: Version6,
			PSK:     psk,
			Mode:    V6ModeUnsafeRaw,
			Reuse:   true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dlFail.Disconnect()
	if _, err := dlFail.DialContext(context.Background(), "tcp", "fail.test:80"); !errors.Is(err, failErr) {
		t.Fatalf("got err %v, want %v", err, failErr)
	}
	time.Sleep(25 * time.Millisecond)
	if got := parentFail.dialCnt.Load(); got != 1 {
		t.Fatalf("failed cold dial triggered extra dial: dialCnt = %d, want 1", got)
	}

	// 2. Non-reuse dialer must NOT trigger warm dial.
	ms := startMockServer(t, Version6, psk, V6ModeUnsafeRaw, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		_, _ = sc.readRequest()
	})
	dNoReuse, parentNoReuse := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnsafeRaw,
		Reuse:   false,
	})
	c, err := dNoReuse.DialContext(context.Background(), "tcp", "noreuse.test:80")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(25 * time.Millisecond)
	_ = c.Close()
	if got := parentNoReuse.dialCnt.Load(); got != 1 {
		t.Fatalf("non-reuse dialer triggered extra dial: dialCnt = %d, want 1", got)
	}
}

func TestReuseColdDialWarmRespectsMaxIdle(t *testing.T) {
	psk := []byte("warm-maxidle-psk-1234")
	ms := startMockServer(t, Version6, psk, V6ModeUnsafeRaw, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
		for {
			if _, err := sc.readRequest(); err != nil {
				return
			}
			sc.rBuf = nil
			_ = sc.w.writeStream([]byte{ReplyTunnel, 'o', 'k'})
			_ = sc.w.writeZeroChunk()
			for {
				_, err := sc.r.readRecord()
				if errors.Is(err, errZeroChunk) {
					break
				}
				if err != nil {
					return
				}
			}
		}
	})

	d, parent := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnsafeRaw,
		Reuse:   true,
		MaxIdle: 1,
	})
	// 1. Cold dial c1 warms 1 spare (dialCnt=2); closing c1 discards s1 because MaxIdle=1 pool is full.
	c1, err := d.DialContext(context.Background(), "tcp", "m1.test:80")
	if err != nil {
		t.Fatal(err)
	}
	waitForPoolState(t, d.pool, func(entries, draining int) bool {
		return entries == 1 && draining == 0
	})
	if got := parent.dialCnt.Load(); got != 2 {
		t.Fatalf("after cold dial 1 + warm spare, dialCnt = %d, want 2", got)
	}
	if got, err := io.ReadAll(c1); err != nil || string(got) != "ok" {
		t.Fatalf("c1 got (%q, %v)", got, err)
	}
	s1 := c1.(*reuseConn).s
	_ = c1.Close()
	if !s1.closed.Load() {
		t.Fatal("expected excess session to close when MaxIdle=1 pool is already full with warmed spare")
	}
	d.pool.mu.Lock()
	entries := len(d.pool.entries)
	d.pool.mu.Unlock()
	if entries != 1 {
		t.Fatalf("pool entries = %d, want 1 (MaxIdle=1)", entries)
	}

	// 2. Sequential warm hit c2 on MaxIdle=1 must NOT trigger a warm dial (avoids 100% TCP churn).
	c2, err := d.DialContext(context.Background(), "tcp", "m2.test:80")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(25 * time.Millisecond)
	if got := parent.dialCnt.Load(); got != 2 {
		t.Fatalf("MaxIdle=1 warm hit must not spawn warm dial: dialCnt = %d, want 2", got)
	}
	if got, err := io.ReadAll(c2); err != nil || string(got) != "ok" {
		t.Fatalf("c2 got (%q, %v)", got, err)
	}
	_ = c2.Close()
	waitForPoolState(t, d.pool, func(entries, draining int) bool {
		return entries == 1 && draining == 0
	})

	// 3. Sequential warm hit c3 reuses c2's session with no new dial.
	c3, err := d.DialContext(context.Background(), "tcp", "m3.test:80")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(c3); err != nil || string(got) != "ok" {
		t.Fatalf("c3 got (%q, %v)", got, err)
	}
	_ = c3.Close()
	if got := parent.dialCnt.Load(); got != 2 {
		t.Fatalf("MaxIdle=1 sequential reuse dialCnt = %d, want 2", got)
	}
	waitForPoolState(t, d.pool, func(entries, draining int) bool {
		return entries == 1 && draining == 0
	})

	// 4. Concurrent burst on MaxIdle=1: c4 warm-hits (no warm), c5 cold-dials (warms 1 spare -> dialCnt=4).
	c4, err := d.DialContext(context.Background(), "tcp", "m4.test:80")
	if err != nil {
		t.Fatal(err)
	}
	if got := parent.dialCnt.Load(); got != 2 {
		t.Fatalf("c4 warm hit dialCnt = %d, want 2", got)
	}
	c5, err := d.DialContext(context.Background(), "tcp", "m5.test:80")
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range []net.Conn{c4, c5} {
		if got, err := io.ReadAll(c); err != nil || string(got) != "ok" {
			t.Fatalf("c%d got (%q, %v)", i+4, got, err)
		}
		_ = c.Close()
	}
	deadline := time.Now().Add(time.Second)
	settled := false
	for time.Now().Before(deadline) {
		d.pool.mu.Lock()
		w := d.pool.warming
		e := len(d.pool.entries)
		dr := len(d.pool.draining)
		d.pool.mu.Unlock()
		if !w && e == 1 && dr == 0 {
			settled = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !settled {
		t.Fatal("timed out waiting for MaxIdle=1 pool to settle with warming=false, entries=1, draining=0")
	}
	if got := parent.dialCnt.Load(); got != 4 {
		t.Fatalf("after MaxIdle=1 concurrent cold dial + warm spare, dialCnt = %d, want 4", got)
	}
}

func TestReuseColdDialWarmEdgeCases(t *testing.T) {
	type fgDialKey struct{}

	t.Run("finishWarm-closes-excess-when-pool-full", func(t *testing.T) {
		psk := []byte("warm-excess-psk-12345")
		ms := startMockServer(t, Version6, psk, V6ModeUnsafeRaw, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
			if _, err := sc.readRequest(); err != nil {
				return
			}
			sc.rBuf = nil
			_ = sc.w.writeStream([]byte{ReplyTunnel, 'o', 'k'})
			_ = sc.w.writeZeroChunk()
			for {
				_, err := sc.r.readRecord()
				if errors.Is(err, errZeroChunk) || err != nil {
					return
				}
			}
		})

		gateWarm := make(chan struct{})
		warmStarted := make(chan struct{}, 2)
		var warmRaw atomic.Value
		parent := &fakeNetDialer{
			addr: ms.ln.Addr().String(),
			dialHook: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var nd net.Dialer
				c, err := nd.DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				if ctx.Value(fgDialKey{}) == nil {
					warmRaw.Store(c)
					warmStarted <- struct{}{}
					<-gateWarm
				}
				return c, nil
			},
		}
		dl, err := NewDialer(parent, protocol.Header{
			ProxyAddress: ms.ln.Addr().String(),
			Feature1: &Config{
				Version: Version6,
				PSK:     psk,
				Mode:    V6ModeUnsafeRaw,
				Reuse:   true,
				MaxIdle: 1,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		sd := dl.(*Dialer)
		t.Cleanup(func() { _ = sd.Disconnect() })

		fgCtx := context.WithValue(context.Background(), fgDialKey{}, true)
		c1, err := sd.DialContext(fgCtx, "tcp", "full.test:80")
		if err != nil {
			t.Fatal(err)
		}
		<-warmStarted
		if got, err := io.ReadAll(c1); err != nil || string(got) != "ok" {
			t.Fatalf("c1 got (%q, %v)", got, err)
		}
		// Fill MaxIdle=1 with c1 BEFORE releasing the gated warm dial.
		_ = c1.Close()
		waitForPoolState(t, sd.pool, func(entries, draining int) bool {
			return entries == 1 && draining == 0
		})
		close(gateWarm)
		// Wait for finishWarm to clear warming and close the excess warmed conn outside the lock.
		deadline := time.Now().Add(time.Second)
		settled := false
		for time.Now().Before(deadline) {
			sd.pool.mu.Lock()
			w := sd.pool.warming
			e := len(sd.pool.entries)
			sd.pool.mu.Unlock()
			if !w && e == 1 {
				settled = true
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !settled {
			t.Fatal("timed out waiting for finishWarm to clear warming")
		}
		raw := warmRaw.Load().(net.Conn)
		for time.Now().Before(deadline) {
			if _, err := raw.Write([]byte("x")); err != nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if _, err := raw.Write([]byte("x")); err == nil {
			t.Fatal("expected excess warmed conn to be closed by finishWarm")
		}
	})

	t.Run("finishWarm-closes-late-conn-after-reopen", func(t *testing.T) {
		psk := []byte("warm-late-psk-1234567")
		ms := startMockServer(t, Version6, psk, V6ModeUnsafeRaw, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
			_, _ = sc.readRequest()
		})

		gateWarm := make(chan struct{})
		warmStarted := make(chan struct{}, 2)
		var warmRaw atomic.Value
		parent := &fakeNetDialer{
			addr: ms.ln.Addr().String(),
			dialHook: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var nd net.Dialer
				// Dial ignoring ctx cancel for the warm conn to simulate a late non-nil return right after reopen().
				c, err := nd.DialContext(context.Background(), network, addr)
				if err != nil {
					return nil, err
				}
				if ctx.Value(fgDialKey{}) == nil {
					warmRaw.Store(c)
					warmStarted <- struct{}{}
					<-gateWarm
				}
				return c, nil
			},
		}
		dl, err := NewDialer(parent, protocol.Header{
			ProxyAddress: ms.ln.Addr().String(),
			Feature1: &Config{
				Version: Version6,
				PSK:     psk,
				Mode:    V6ModeUnsafeRaw,
				Reuse:   true,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		sd := dl.(*Dialer)
		t.Cleanup(func() { _ = sd.Disconnect() })

		fgCtx := context.WithValue(context.Background(), fgDialKey{}, true)
		c1, err := sd.DialContext(fgCtx, "tcp", "late.test:80")
		if err != nil {
			t.Fatal(err)
		}
		<-warmStarted
		if err := sd.Connect(); err != nil {
			t.Fatal(err)
		}
		close(gateWarm)
		_ = c1.Close()

		deadline := time.Now().Add(time.Second)
		raw := warmRaw.Load().(net.Conn)
		for time.Now().Before(deadline) {
			if _, err := raw.Write([]byte("x")); err != nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if _, err := raw.Write([]byte("x")); err == nil {
			t.Fatal("expected late warmed conn from prior generation to be closed")
		}
		sd.pool.mu.Lock()
		entries := len(sd.pool.entries)
		sd.pool.mu.Unlock()
		if entries != 0 {
			t.Fatalf("late warmed conn leaked into reopened pool: entries=%d", entries)
		}
	})

	t.Run("dead-idle-discard-falls-through-to-cold-dial-warm", func(t *testing.T) {
		psk := []byte("warm-dead-idle-psk-12")
		ms := startMockServer(t, Version6, psk, V6ModeUnsafeRaw, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
			if _, err := sc.readRequest(); err != nil {
				return
			}
			sc.rBuf = nil
			_ = sc.w.writeStream([]byte{ReplyTunnel, 'o', 'k'})
			_ = sc.w.writeZeroChunk()
		})

		d, parent := newTestDialer(t, ms.ln.Addr().String(), Config{
			Version: Version6,
			PSK:     psk,
			Mode:    V6ModeUnsafeRaw,
			Reuse:   true,
		})
		// Populate pool with 1 session and wait for its warm spare, then kill all idle sockets.
		c1, err := d.DialContext(context.Background(), "tcp", "s1.test:80")
		if err != nil {
			t.Fatal(err)
		}
		waitForPoolState(t, d.pool, func(entries, draining int) bool {
			return entries == 1 && draining == 0
		})
		_ = c1.Close()
		waitForPoolState(t, d.pool, func(entries, draining int) bool {
			return entries == 2 && draining == 0
		})

		d.pool.mu.Lock()
		for _, e := range d.pool.entries {
			_ = e.session.conn.Close()
		}
		d.pool.mu.Unlock()
		dialsBefore := parent.dialCnt.Load()

		// DialContext discards all dead entries via isIdleConnAlive, cold-dials c2, and warms 1 fresh spare.
		c2, err := d.DialContext(context.Background(), "tcp", "s2.test:80")
		if err != nil {
			t.Fatal(err)
		}
		waitForPoolState(t, d.pool, func(entries, draining int) bool {
			return entries == 1 && draining == 0
		})
		if got := parent.dialCnt.Load() - dialsBefore; got != 2 {
			t.Fatalf("expected 2 new dials (1 cold + 1 warm spare) after dead idle discard, got %d", got)
		}
		if got, err := io.ReadAll(c2); err != nil || string(got) != "ok" {
			t.Fatalf("c2 got (%q, %v)", got, err)
		}
		_ = c2.Close()
	})

	t.Run("warm-hit-prunes-expired-sibling-and-warms", func(t *testing.T) {
		psk := []byte("warm-expired-sib-psk1")
		ms := startMockServer(t, Version6, psk, V6ModeUnsafeRaw, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
			if _, err := sc.readRequest(); err != nil {
				return
			}
			sc.rBuf = nil
			_ = sc.w.writeStream([]byte{ReplyTunnel, 'o', 'k'})
			_ = sc.w.writeZeroChunk()
		})

		d, parent := newTestDialer(t, ms.ln.Addr().String(), Config{
			Version: Version6,
			PSK:     psk,
			Mode:    V6ModeUnsafeRaw,
			Reuse:   true,
		})
		// Populate pool with [old, fresh] (2 idle entries).
		c1, err := d.DialContext(context.Background(), "tcp", "sib1.test:80")
		if err != nil {
			t.Fatal(err)
		}
		waitForPoolState(t, d.pool, func(entries, draining int) bool {
			return entries == 1 && draining == 0
		})
		_ = c1.Close()
		waitForPoolState(t, d.pool, func(entries, draining int) bool {
			return entries == 2 && draining == 0
		})

		// Backdate the bottom entry (old) past reusePoolMaxIdleAge while leaving top (fresh) valid.
		d.pool.mu.Lock()
		oldSess := d.pool.entries[0].session
		d.pool.entries[0].idleFrom = time.Now().Add(-reusePoolMaxIdleAge - time.Second)
		d.pool.mu.Unlock()
		dialsBefore := parent.dialCnt.Load()

		// LIFO take() pops fresh; tryStartWarm prunes expired old and warms 1 fresh spare.
		c2, err := d.DialContext(context.Background(), "tcp", "sib2.test:80")
		if err != nil {
			t.Fatal(err)
		}
		waitForPoolState(t, d.pool, func(entries, draining int) bool {
			return entries == 1 && draining == 0
		})
		if !oldSess.closed.Load() {
			t.Fatal("expected expired sibling session to be closed by tryStartWarm")
		}
		if got := parent.dialCnt.Load() - dialsBefore; got != 1 {
			t.Fatalf("expected 1 warm dial after pruning expired sibling, got %d", got)
		}
		if got, err := io.ReadAll(c2); err != nil || string(got) != "ok" {
			t.Fatalf("c2 got (%q, %v)", got, err)
		}
		_ = c2.Close()
	})

	t.Run("warm-hit-single-flight-when-warm-already-in-flight", func(t *testing.T) {
		psk := []byte("warm-hit-sf-psk-12345")
		ms := startMockServer(t, Version6, psk, V6ModeUnsafeRaw, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
			if _, err := sc.readRequest(); err != nil {
				return
			}
			sc.rBuf = nil
			_ = sc.w.writeStream([]byte{ReplyTunnel, 'o', 'k'})
			_ = sc.w.writeZeroChunk()
		})

		gateWarm := make(chan struct{})
		warmStarted := make(chan struct{}, 4)
		parent := &fakeNetDialer{
			addr: ms.ln.Addr().String(),
			dialHook: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var nd net.Dialer
				if ctx.Value(fgDialKey{}) == nil {
					warmStarted <- struct{}{}
					select {
					case <-gateWarm:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return nd.DialContext(ctx, network, addr)
			},
		}
		dl, err := NewDialer(parent, protocol.Header{
			ProxyAddress: ms.ln.Addr().String(),
			Feature1: &Config{
				Version: Version6,
				PSK:     psk,
				Mode:    V6ModeUnsafeRaw,
				Reuse:   true,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		sd := dl.(*Dialer)
		t.Cleanup(func() { _ = sd.Disconnect() })

		fgCtx := context.WithValue(context.Background(), fgDialKey{}, true)
		c1, err := sd.DialContext(fgCtx, "tcp", "sf1.test:80")
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-warmStarted:
		case <-time.After(time.Second):
			t.Fatal("expected initial warm dial to start")
		}
		if got := parent.dialCnt.Load(); got != 2 {
			t.Fatalf("after c1 cold dial + gated warm dial, dialCnt = %d, want 2", got)
		}

		// Close unused c1 so it returns immediately to entries while warming is still true.
		if err := c1.Close(); err != nil {
			t.Fatal(err)
		}
		waitForPoolState(t, sd.pool, func(entries, draining int) bool {
			return entries == 1 && draining == 0
		})

		// c2 warm-hits c1 (empties entries to 0 while warming == true) -> must NOT spawn duplicate warm dial.
		c2, err := sd.DialContext(fgCtx, "tcp", "sf2.test:80")
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(25 * time.Millisecond)
		if got := parent.dialCnt.Load(); got != 2 {
			t.Fatalf("warm hit while warm in flight must not spawn duplicate warm dial: dialCnt = %d, want 2", got)
		}

		close(gateWarm)
		waitForPoolState(t, sd.pool, func(entries, draining int) bool {
			return entries == 1 && draining == 0
		})
		if got, err := io.ReadAll(c2); err != nil || string(got) != "ok" {
			t.Fatalf("c2 got (%q, %v)", got, err)
		}
		_ = c2.Close()
		waitForPoolState(t, sd.pool, func(entries, draining int) bool {
			return entries == 2 && draining == 0
		})
	})

	t.Run("partial-dead-idle-discard-warm-hits-and-warms", func(t *testing.T) {
		psk := []byte("warm-partial-dead-pk1")
		ms := startMockServer(t, Version6, psk, V6ModeUnsafeRaw, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
			if _, err := sc.readRequest(); err != nil {
				return
			}
			sc.rBuf = nil
			_ = sc.w.writeStream([]byte{ReplyTunnel, 'o', 'k'})
			_ = sc.w.writeZeroChunk()
		})

		d, parent := newTestDialer(t, ms.ln.Addr().String(), Config{
			Version: Version6,
			PSK:     psk,
			Mode:    V6ModeUnsafeRaw,
			Reuse:   true,
		})
		// Populate pool with 2 entries: [bottomAlive, topDead].
		c1, err := d.DialContext(context.Background(), "tcp", "pd1.test:80")
		if err != nil {
			t.Fatal(err)
		}
		waitForPoolState(t, d.pool, func(entries, draining int) bool {
			return entries == 1 && draining == 0
		})
		_ = c1.Close()
		waitForPoolState(t, d.pool, func(entries, draining int) bool {
			return entries == 2 && draining == 0
		})

		d.pool.mu.Lock()
		_ = d.pool.entries[1].session.conn.Close()
		d.pool.mu.Unlock()
		dialsBefore := parent.dialCnt.Load()

		// take() discards dead top, loops and warm-hits alive bottom (emptying pool) -> 1 warm dial only.
		c2, err := d.DialContext(context.Background(), "tcp", "pd2.test:80")
		if err != nil {
			t.Fatal(err)
		}
		waitForPoolState(t, d.pool, func(entries, draining int) bool {
			return entries == 1 && draining == 0
		})
		if got := parent.dialCnt.Load() - dialsBefore; got != 1 {
			t.Fatalf("expected 1 new dial (warm spare only) after partial dead idle discard, got %d", got)
		}
		if got, err := io.ReadAll(c2); err != nil || string(got) != "ok" {
			t.Fatalf("c2 got (%q, %v)", got, err)
		}
		_ = c2.Close()
	})

	t.Run("disconnect-during-cold-dial-closes-session-and-returns-errclosed", func(t *testing.T) {
		psk := []byte("warm-disc-cold-psk-12")
		ms := startMockServer(t, Version6, psk, V6ModeUnsafeRaw, func(_ net.Conn, sc *serverCodec, _ *mockServer) {
			_, _ = sc.readRequest()
		})

		var sd *Dialer
		var dialedRaw net.Conn
		parent := &fakeNetDialer{
			addr: ms.ln.Addr().String(),
			dialHook: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var nd net.Dialer
				c, err := nd.DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				dialedRaw = c
				if err := sd.Disconnect(); err != nil {
					return nil, err
				}
				return c, nil
			},
		}
		dl, err := NewDialer(parent, protocol.Header{
			ProxyAddress: ms.ln.Addr().String(),
			Feature1: &Config{
				Version: Version6,
				PSK:     psk,
				Mode:    V6ModeUnsafeRaw,
				Reuse:   true,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		sd = dl.(*Dialer)
		t.Cleanup(func() { _ = sd.Disconnect() })

		if _, err := sd.DialContext(context.Background(), "tcp", "disc-cold.test:80"); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed when Disconnect races cold dial, got %v", err)
		}
		if dialedRaw == nil {
			t.Fatal("expected dialHook to run")
		}
		if _, err := dialedRaw.Write([]byte("x")); err == nil {
			t.Fatal("expected cold-dialed conn to be closed after !open from tryStartWarm")
		}
		sd.pool.mu.Lock()
		entries, warming := len(sd.pool.entries), sd.pool.warming
		sd.pool.mu.Unlock()
		if entries != 0 || warming {
			t.Fatalf("after Disconnect during cold dial got entries=%d warming=%v, want 0 false", entries, warming)
		}
	})
}

func TestArgon2id3x8MatchesXCrypto(t *testing.T) {
	salt16 := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	cases := []struct {
		name string
		psk  []byte
		salt []byte
	}{
		{"both_empty", nil, nil},
		{"empty_psk", nil, salt16},
		{"1b_psk", []byte("a"), salt16},
		{"12b_psk", []byte("0123456789ab"), salt16},
		{"16b_psk", []byte("0123456789abcdef"), salt16},
		{"32b_psk", bytes.Repeat([]byte("k"), 32), salt16},
		{"64b_psk", bytes.Repeat([]byte("z"), 64), salt16},
		{"255b_psk", bytes.Repeat([]byte{0xa5}, 255), salt16},
		{"total_511_boundary", bytes.Repeat([]byte{0x11}, 455), salt16},
		{"total_512_boundary", bytes.Repeat([]byte{0x22}, 456), salt16},
		{"total_513_boundary", bytes.Repeat([]byte{0x33}, 457), salt16},
		{"500b_psk_fallback", bytes.Repeat([]byte{0x5a}, 500), salt16},
		{"short_salt", []byte("test-psk-123456"), []byte{1, 2, 3, 4}},
		{"empty_salt", []byte("test-psk-123456"), nil},
		{"long_salt_fallback", bytes.Repeat([]byte("p"), 200), bytes.Repeat([]byte("s"), 400)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := argon2id3x8(tc.psk, tc.salt)
			want := argon2.IDKey(tc.psk, tc.salt, 3, 8, 1, 32)[:16]
			if !bytes.Equal(got[:], want) {
				t.Fatalf("mismatch for %s: got %x, want %x", tc.name, got, want)
			}
		})
	}

	// Random PSK/salt pairs including varied lengths.
	for i := range 64 {
		psk := make([]byte, (i*17)%300)
		salt := make([]byte, (i*7)%32)
		if _, err := cryptorand.Read(psk); err != nil {
			t.Fatal(err)
		}
		if _, err := cryptorand.Read(salt); err != nil {
			t.Fatal(err)
		}
		got := argon2id3x8(psk, salt)
		want := argon2.IDKey(psk, salt, 3, 8, 1, 32)[:16]
		if !bytes.Equal(got[:], want) {
			t.Fatalf("random case %d (psk=%d, salt=%d): got %x, want %x", i, len(psk), len(salt), got, want)
		}
	}

	// Concurrent pool isolation check under -race.
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			psk := bytes.Repeat([]byte{byte(id + 1)}, 16+id)
			var salt [16]byte
			for j := range 20 {
				salt[0] = byte(id)
				salt[1] = byte(j)
				got := argon2id3x8(psk, salt[:])
				want := argon2.IDKey(psk, salt[:], 3, 8, 1, 32)[:16]
				if !bytes.Equal(got[:], want) {
					t.Errorf("goroutine %d iter %d mismatch: got %x, want %x", id, j, got, want)
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestArgon2id3x8ZeroAllocs(t *testing.T) {
	psk := []byte("0123456789abcdef0123456789abcdef")
	salt := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	// Warm the pool.
	_ = argon2id3x8(psk, salt)
	allocs := testing.AllocsPerRun(200, func() {
		_ = argon2id3x8(psk, salt)
	})
	if allocs != 0 {
		t.Fatalf("argon2id3x8 allocs/op = %v, want 0", allocs)
	}
}

func BenchmarkArgon2id3x8(b *testing.B) {
	psk := []byte("0123456789abcdef0123456789abcdef")
	salt := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	b.ReportAllocs()
	for b.Loop() {
		_ = argon2id3x8(psk, salt)
	}
}

func BenchmarkArgon2idXCrypto(b *testing.B) {
	psk := []byte("0123456789abcdef0123456789abcdef")
	salt := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	b.ReportAllocs()
	for b.Loop() {
		_ = argon2.IDKey(psk, salt, 3, 8, 1, 32)
	}
}

func BenchmarkDeriveAEAD(b *testing.B) {
	psk := []byte("0123456789abcdef0123456789abcdef")
	salt := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := deriveAEAD(psk, salt); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDeriveAEADStd(b *testing.B) {
	psk := []byte("0123456789abcdef0123456789abcdef")
	salt := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	b.ReportAllocs()
	for b.Loop() {
		key := argon2.IDKey(psk, salt, 3, 8, 1, 32)[:16]
		blk, err := newAESGCMForBench(key)
		if err != nil {
			b.Fatal(err)
		}
		_ = blk
	}
}

func newAESGCMForBench(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}
