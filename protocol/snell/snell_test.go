package snell

import (
	"bytes"
	"context"
	"crypto/cipher"
	cryptorand "crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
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
	sc.w.release()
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
			if got := parentReuse.dialCnt.Load(); got != 1 {
				t.Fatalf("reuse opened %d underlying TCP conns, want 1", got)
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
	})

	d, parent := newTestDialer(t, ms.ln.Addr().String(), Config{
		Version: Version6,
		PSK:     psk,
		Mode:    V6ModeUnshaped,
		Reuse:   true,
	})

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

	// Abort before peer EOF must NOT put session back in pool.
	c3, err := d.DialContext(context.Background(), "tcp", "c.test:80")
	if err != nil {
		t.Fatal(err)
	}
	_ = c3.Close()
	if got := len(d.pool.entries); got != 0 {
		t.Fatalf("dirty conn leaked back into pool: len=%d", got)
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
