package smux

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/socks5"
	smuxcore "github.com/daeuniverse/outbound/transport/smux/smux"
	"github.com/daeuniverse/outbound/transport/smux/yamux"
	"golang.org/x/net/http2"
)

type testSingMuxServerOpts struct {
	brutalEnabled bool
	brutalRecvBPS uint64
	streamErrMsg  string
	tcpBanner     []byte
	deferH2Header bool
}

type testH2ServerConn struct {
	reader io.ReadCloser
	writer http.ResponseWriter
	flush  http.Flusher
	done   chan struct{}
	mu     sync.Mutex
	closed bool
	once   sync.Once
}

func (c *testH2ServerConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
func (c *testH2ServerConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	n, err := c.writer.Write(p)
	if err == nil {
		c.flush.Flush()
	}
	return n, err
}
func (c *testH2ServerConn) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		_ = c.reader.Close()
		close(c.done)
	})
	return nil
}
func (c *testH2ServerConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *testH2ServerConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *testH2ServerConn) SetDeadline(time.Time) error      { return nil }
func (c *testH2ServerConn) SetReadDeadline(time.Time) error  { return nil }
func (c *testH2ServerConn) SetWriteDeadline(time.Time) error { return nil }
func (c *testH2ServerConn) CloseWrite() error                { return c.Close() }

func startTestSingMuxServer(t *testing.T, opts testSingMuxServerOpts, seenProto, seenPad *atomic.Int32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveTestSingMux(c, opts, seenProto, seenPad)
		}
	}()
	return ln.Addr().String()
}

func readTestSocksAddr(r io.Reader) (string, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return "", err
	}
	switch atyp[0] {
	case 1: // IPv4 + port
		var b [6]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", err
		}
		return net.IP(b[:4]).String(), nil
	case 3: // domain + port
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		b := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return string(b[:l[0]]), nil
	case 4: // IPv6 + port
		var b [18]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", err
		}
		return net.IP(b[:16]).String(), nil
	default:
		return "", fmt.Errorf("unknown atyp %d", atyp[0])
	}
}

func serveTestSingMux(conn net.Conn, opts testSingMuxServerOpts, seenProto, seenPad *atomic.Int32) {
	defer conn.Close()
	_, proto, pad, err := readMuxRequest(conn)
	if err != nil {
		return
	}
	if seenProto != nil {
		seenProto.Store(int32(proto))
	}
	if seenPad != nil {
		if pad {
			seenPad.Store(1)
		} else {
			seenPad.Store(0)
		}
	}
	if pad {
		conn = newPaddingConn(conn)
	}
	handleStream := func(st net.Conn) {
		defer st.Close()
		var flagsBuf [2]byte
		if _, err := io.ReadFull(st, flagsBuf[:]); err != nil {
			return
		}
		flags := binary.BigEndian.Uint16(flagsBuf[:])
		fqdn, err := readTestSocksAddr(st)
		if err != nil {
			return
		}
		if opts.streamErrMsg != "" {
			msg := []byte(opts.streamErrMsg)
			var resp []byte
			resp = append(resp, statusError)
			resp = binary.AppendUvarint(resp, uint64(len(msg)))
			resp = append(resp, msg...)
			_, _ = st.Write(resp)
			return
		}
		if flags&flagUDP != 0 {
			// sing-mux sends 1-byte statusSuccess before stream data.
			if _, err := st.Write([]byte{statusSuccess}); err != nil {
				return
			}
			// Echo PacketAddr UDP datagrams: [addr][len(2)][payload]
			var hdr [32]byte
			for {
				ap, alen, err := socks5.ReadAddrPortBuf(st, hdr[:])
				if err != nil {
					return
				}
				if _, err := io.ReadFull(st, hdr[alen:alen+2]); err != nil {
					return
				}
				plen := int(binary.BigEndian.Uint16(hdr[alen : alen+2]))
				pay := make([]byte, plen)
				if _, err := io.ReadFull(st, pay); err != nil {
					return
				}
				outHdrLen := socks5.PutAddrPortLen(hdr[:], ap, uint16(plen))
				pkt := append(hdr[:outHdrLen], pay...)
				if _, err := st.Write(pkt); err != nil {
					return
				}
			}
		}
		if fqdn == BrutalExchangeDomain {
			if _, err := st.Write([]byte{statusSuccess}); err != nil {
				return
			}
			var req [8]byte
			if _, err := io.ReadFull(st, req[:]); err != nil {
				return
			}
			if !opts.brutalEnabled {
				msg := []byte("brutal disabled")
				var resp []byte
				resp = append(resp, 0)
				resp = binary.AppendUvarint(resp, uint64(len(msg)))
				resp = append(resp, msg...)
				_, _ = st.Write(resp)
				return
			}
			var resp [9]byte
			resp[0] = 1
			binary.BigEndian.PutUint64(resp[1:9], opts.brutalRecvBPS)
			_, _ = st.Write(resp[:])
			return
		}
		if _, err := st.Write([]byte{statusSuccess}); err != nil {
			return
		}
		if len(opts.tcpBanner) > 0 {
			if _, err := st.Write(opts.tcpBanner); err != nil {
				return
			}
		}
		_, _ = io.Copy(st, st)
	}

	switch proto {
	case ProtocolSmux:
		cfg := *smuxcore.DefaultConfig
		cfg.KeepAliveDisabled = true
		sess, err := smuxcore.Server(conn, &cfg)
		if err != nil {
			return
		}
		defer sess.Close()
		for {
			st, err := sess.AcceptStream()
			if err != nil {
				return
			}
			go handleStream(st)
		}
	case ProtocolYAMux:
		sess := yamux.Server(conn)
		defer sess.Close()
		for {
			st, err := sess.AcceptStream()
			if err != nil {
				return
			}
			go handleStream(st)
		}
	case ProtocolH2Mux:
		var h2s http2.Server
		h2s.MaxReadFrameSize = 32768
		h2s.ServeConn(conn, &http2.ServeConnOpts{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fl := w.(http.Flusher)
				if !opts.deferH2Header {
					w.WriteHeader(http.StatusOK)
					fl.Flush()
				}
				sc := &testH2ServerConn{
					reader: r.Body,
					writer: w,
					flush:  fl,
					done:   make(chan struct{}),
				}
				handleStream(sc)
				_ = sc.Close()
			}),
		})
	}
}

func TestSingMuxProtocolAndPaddingMatrixE2E(t *testing.T) {
	protocols := []string{"smux", "yamux", "h2mux"}
	for _, proto := range protocols {
		for _, pad := range []bool{false, true} {
			name := fmt.Sprintf("%s_pad_%t", proto, pad)
			t.Run(name, func(t *testing.T) {
				var seenProto, seenPad atomic.Int32
				seenProto.Store(-1)
				seenPad.Store(-1)
				addr := startTestSingMuxServer(t, testSingMuxServerOpts{}, &seenProto, &seenPad)
				d := &Smux{
					Dialer:      &countingDialer{addr: addr},
					Protocol:    proto,
					Padding:     pad,
					Concurrency: 8,
					IdleTimeout: 30 * time.Second,
					MaxDialing:  2,
				}
				if err := d.Connect(); err != nil {
					t.Fatal(err)
				}
				defer d.Disconnect()

				// Concurrent TCP streams including >128KB payload crossing >16 padded frames.
				const nStreams = 4
				var wg sync.WaitGroup
				errCh := make(chan error, nStreams)
				for i := range nStreams {
					wg.Add(1)
					go func(idx int) {
						defer wg.Done()
						ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
						defer cancel()
						c, err := d.DialContext(ctx, "tcp", "1.2.3.4:80")
						if err != nil {
							errCh <- err
							return
						}
						defer c.Close()
						size := 1024
						if idx == 0 {
							size = 160 * 1024
						}
						payload := make([]byte, size)
						_, _ = rand.Read(payload)
						wDone := make(chan error, 1)
						go func() {
							_, err := c.Write(payload)
							wDone <- err
						}()
						got := make([]byte, size)
						if _, err := io.ReadFull(c, got); err != nil {
							errCh <- err
							return
						}
						if err := <-wDone; err != nil {
							errCh <- err
							return
						}
						if !bytes.Equal(got, payload) {
							errCh <- errors.New("TCP echo mismatch")
						}
					}(i)
				}
				wg.Wait()
				close(errCh)
				for err := range errCh {
					t.Fatal(err)
				}

				// Verify server observed expected protocol and padding flag.
				wantProto, _ := ParseProtocol(proto)
				if got := byte(seenProto.Load()); got != wantProto {
					t.Fatalf("server saw proto %d, want %d", got, wantProto)
				}
				wantPad := int32(0)
				if pad {
					wantPad = 1
				}
				if got := seenPad.Load(); got != wantPad {
					t.Fatalf("server saw padding %d, want %d", got, wantPad)
				}

				// UDP PacketAddr round-trip.
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				pc, err := d.ListenPacket(ctx, "8.8.8.8:53")
				if err != nil {
					t.Fatal(err)
				}
				defer pc.Close()
				uc := pc.(*UDPConn)
				msg := []byte("hello-mux-udp-" + name)
				dst := netip.MustParseAddrPort("8.8.8.8:53")
				if _, err := uc.WriteToAddrPort(msg, dst); err != nil {
					t.Fatal(err)
				}
				rbuf := make([]byte, 256)
				n, gotAP, err := uc.ReadFromAddrPort(rbuf)
				if err != nil {
					t.Fatal(err)
				}
				if gotAP != dst || !bytes.Equal(rbuf[:n], msg) {
					t.Fatalf("UDP got (%v, %q), want (%v, %q)", gotAP, rbuf[:n], dst, msg)
				}
			})
		}
	}
}

func TestSingMuxReadResponseUvarintAndBrutalExchange(t *testing.T) {
	// 1. statusError with uvarint length returns without waiting for EOF.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		msg := []byte("dial \x00refused")
		var frame []byte
		frame = append(frame, statusError)
		frame = binary.AppendUvarint(frame, uint64(len(msg)))
		frame = append(frame, msg...)
		_, _ = c2.Write(frame)
		// Deliberately keep c2 open to prove ReadResponse doesn't block for EOF.
	}()
	err := ReadResponse(c1)
	if err == nil || !strings.Contains(err.Error(), "dial refused") {
		t.Fatalf("ReadResponse err = %v, want sanitized 'dial refused'", err)
	}

	// Oversized uvarint error rejected.
	c3, c4 := net.Pipe()
	defer c3.Close()
	defer c4.Close()
	go func() {
		var frame []byte
		frame = append(frame, statusError)
		frame = binary.AppendUvarint(frame, maxResponseErrorLen+1)
		_, _ = c4.Write(frame)
	}()
	if err := ReadResponse(c3); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("expected too large error, got %v", err)
	}

	// 2. Brutal exchange succeeds when server supports it.
	addrOK := startTestSingMuxServer(t, testSingMuxServerOpts{brutalEnabled: true, brutalRecvBPS: 12_500_000}, nil, nil)
	dOK := &Smux{
		Dialer:   &countingDialer{addr: addrOK},
		Protocol: "smux",
		Padding:  true,
		Brutal: BrutalConfig{
			Enabled:    true,
			SendBPS:    12_500_000,
			ReceiveBPS: 12_500_000,
		},
	}
	defer dOK.Disconnect()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dOK.DialContext(ctx, "tcp", "1.2.3.4:80")
	if err != nil {
		t.Fatalf("brutal enabled DialContext: %v", err)
	}
	_ = conn.Close()

	// 3. Brutal exchange fails cleanly when server rejects it.
	addrNo := startTestSingMuxServer(t, testSingMuxServerOpts{brutalEnabled: false}, nil, nil)
	dNo := &Smux{
		Dialer:   &countingDialer{addr: addrNo},
		Protocol: "yamux",
		Brutal: BrutalConfig{
			Enabled:    true,
			SendBPS:    12_500_000,
			ReceiveBPS: 12_500_000,
		},
	}
	defer dNo.Disconnect()
	if _, err := dNo.DialContext(ctx, "tcp", "1.2.3.4:80"); err == nil || !strings.Contains(err.Error(), "brutal") {
		t.Fatalf("expected brutal error when server disabled, got %v", err)
	}

	// 4. unwrapSyscallConn walks through Upstream() wrappers to *net.TCPConn.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if ac, err := ln.Accept(); err == nil {
			_ = ac.Close()
		}
	}()
	tcpConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer tcpConn.Close()
	wrapped := newPaddingConn(&Conn{Conn: tcpConn})
	if sc, ok := unwrapSyscallConn(wrapped); !ok || sc == nil {
		t.Fatal("unwrapSyscallConn failed to reach *net.TCPConn through paddingConn+Conn")
	}
}

func TestPaddingConnEdgeCases(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Verify Upstream().
	pc := newPaddingConn(c1).(*paddingConn)
	if pc.Upstream() != c1 {
		t.Fatal("paddingConn.Upstream mismatch")
	}

	// Partial header timeout recovery + partial padding drain timeout recovery.
	go func() {
		_, _ = c2.Write([]byte{0, 2}) // partial 4-byte header
		time.Sleep(80 * time.Millisecond)
		// finish header: dataLen=2, padLen=4
		_, _ = c2.Write([]byte{0, 4, 'h', 'i', 0, 0})
		time.Sleep(80 * time.Millisecond)
		_, _ = c2.Write([]byte{0, 0, 0, 2, 0, 0, 'o', 'k'})
	}()
	_ = c1.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	var out [2]byte
	if _, err := pc.Read(out[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected deadline exceeded on partial header, got %v", err)
	}
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(pc, out[:]); err != nil || string(out[:]) != "hi" {
		t.Fatalf("first read got %q err=%v", out[:], err)
	}
	_ = c1.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	if _, err := pc.Read(out[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected deadline exceeded on partial padding drain, got %v", err)
	}
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(pc, out[:]); err != nil || string(out[:]) != "ok" {
		t.Fatalf("second read got %q err=%v", out[:], err)
	}

	// Coalesced single write for >64KB payload with zeroed padding tail.
	rec := &recordingConn{}
	pw := newPaddingConn(rec).(*paddingConn)
	big := make([]byte, maxPaddingChunk+100)
	_, _ = rand.Read(big)
	if n, err := pw.Write(big); err != nil || n != len(big) {
		t.Fatalf("big padded Write: n=%d err=%v", n, err)
	}
	if len(rec.writes) != 2 {
		t.Fatalf("expected 2 coalesced padded writes for >65535B, got %d", len(rec.writes))
	}
	for i, w := range rec.writes {
		dl := int(binary.BigEndian.Uint16(w[0:2]))
		pl := int(binary.BigEndian.Uint16(w[2:4]))
		if len(w) != 4+dl+pl || pl < minPaddingBytes {
			t.Fatalf("write %d malformed: len=%d dl=%d pl=%d", i, len(w), dl, pl)
		}
		for _, b := range w[4+dl:] {
			if b != 0 {
				t.Fatalf("write %d padding byte not zeroed", i)
			}
		}
	}
}

type recordingConn struct {
	net.Conn
	writes [][]byte
}

func (r *recordingConn) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	r.writes = append(r.writes, cp)
	return len(p), nil
}

func TestSmuxStandaloneLinkParseExportAndPool(t *testing.T) {
	raw := "h2mux://?padding=1&concurrency=16&idle_timeout=120&min_spare=2&max_dialing=3&brutal=1&up=50&down=100mbps#my-mux"
	cfg, err := ParseURL(raw)
	if err != nil {
		t.Fatalf("ParseURL: %v", err)
	}
	if cfg.Options.Protocol != "h2mux" || !cfg.Options.Padding || cfg.Options.Concurrency != 16 ||
		cfg.Options.IdleTimeout != 120 || cfg.Options.MinSpare != 2 || cfg.Options.MaxDialing != 3 ||
		!cfg.Options.Brutal || cfg.Options.BrutalUp != "50" || cfg.Options.BrutalDown != "100mbps" ||
		cfg.Name != "my-mux" {
		t.Fatalf("unexpected parsed LinkConfig: %+v", cfg)
	}
	reparsed, err := ParseURL(cfg.ExportToURL())
	if err != nil {
		t.Fatalf("re-parse: %v", err)
	}
	if reparsed.Options != cfg.Options || reparsed.Name != cfg.Name {
		t.Fatalf("round-trip mismatch: got %+v want %+v", reparsed, cfg)
	}

	// Register via dialer.NewFromLink.
	for _, scheme := range []string{"smux://", "h2mux://?padding=1", "yamux://?padding=1"} {
		ds, prop, err := dialer.NewFromLink(scheme)
		if err != nil || len(ds) != 1 {
			t.Fatalf("NewFromLink(%q): len=%d err=%v", scheme, len(ds), err)
		}
		if prop.Protocol == "" {
			t.Fatalf("empty protocol for %q", scheme)
		}
	}

	// Validation errors.
	for _, bad := range []string{
		"http://127.0.0.1:80",
		"smux://?protocol=bogus",
		"smux://?brutal=1&up=0&down=100",
		"smux://?concurrency=-1",
	} {
		if _, err := ParseURL(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}

	// Verify pool pre-warm (MinSpare) works with yamux.
	addr := startTestSingMuxServer(t, testSingMuxServerOpts{}, nil, nil)
	d := &Smux{
		Dialer:     &countingDialer{addr: addr},
		Protocol:   "yamux",
		Padding:    true,
		MinSpare:   2,
		MaxDialing: 2,
	}
	if err := d.Connect(); err != nil {
		t.Fatal(err)
	}
	defer d.Disconnect()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		d.mu.Lock()
		n := d.countSpareLocked()
		d.mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	d.mu.Lock()
	n := d.countSpareLocked()
	d.mu.Unlock()
	if n < 2 {
		t.Fatalf("expected >=2 yamux spare sessions, got %d", n)
	}

	// Check dialer error on unsupported network.
	if _, err := d.DialContext(context.Background(), "sctp", "1.1.1.1:1"); !errors.Is(err, netproxy.UnsupportedTunnelTypeError) {
		t.Fatalf("expected UnsupportedTunnelTypeError, got %v", err)
	}

	// Brutal cold-pool burst serializes onto a single underlying TCP session.
	bAddr := startTestSingMuxServer(t, testSingMuxServerOpts{brutalEnabled: true, brutalRecvBPS: 12_500_000}, nil, nil)
	bParent := &countingDialer{addr: bAddr}
	bDialer := &Smux{
		Dialer:     bParent,
		Protocol:   "smux",
		MaxDialing: 4,
		Brutal:     BrutalConfig{Enabled: true, SendBPS: 12_500_000, ReceiveBPS: 12_500_000},
	}
	defer bDialer.Disconnect()
	var bwg sync.WaitGroup
	for range 8 {
		bwg.Add(1)
		go func() {
			defer bwg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if c, err := bDialer.DialContext(ctx, "tcp", "1.2.3.4:80"); err == nil {
				_ = c.Close()
			}
		}()
	}
	bwg.Wait()
	if dc := bParent.dialCount.Load(); dc != 1 {
		t.Fatalf("Brutal cold-pool burst opened %d sessions, want 1", dc)
	}

	// h2mux SetDeadline clear race & pass-through after 16 padded frames + writeBroken poison.
	if _, err := ParseURL("smux://?brutal=1"); err == nil {
		t.Fatal("expected error for brutal=1 without up/down")
	}
	if _, err := ParseURL("smux://?brutal=1&up=10kbps&down=10kbps"); err == nil {
		t.Fatal("expected error for brutal below BrutalMinSpeedBPS")
	}
	ptRec := &recordingConn{}
	ptConn := newPaddingConn(ptRec).(*paddingConn)
	for i := range kFirstPaddings + 2 {
		if _, err := ptConn.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(ptRec.writes[kFirstPaddings]); got != 1 {
		t.Fatalf("expected unpadded 1-byte pass-through write after %d frames, got %d bytes", kFirstPaddings, got)
	}
	failConn := &failFirstWriteConn{}
	failPad := newPaddingConn(failConn).(*paddingConn)
	if _, err := failPad.Write([]byte("boom")); err == nil {
		t.Fatal("expected error on first padded write failure")
	}
	if _, err := failPad.Write([]byte("after")); err == nil {
		t.Fatal("expected sticky writeBroken error on paddingConn")
	}
}

func TestSmuxExportRoundTripNewFromLinkAndEmptyPacketAddr(t *testing.T) {
	// ExportToURL must always include "://" so dialer.NewFromLink can re-parse it.
	for _, raw := range []string{
		"smux://",
		"h2mux://?padding=1&concurrency=8#my-mux",
		"yamux://?padding=1&min_spare=1",
	} {
		cfg, err := ParseURL(raw)
		if err != nil {
			t.Fatalf("ParseURL(%q): %v", raw, err)
		}
		exported := cfg.ExportToURL()
		if _, _, err := dialer.NewFromLink(exported); err != nil {
			t.Fatalf("dialer.NewFromLink(%q) failed: %v", exported, err)
		}
	}

	// New(nil, ...) must reject nil parent dialer.
	if _, err := New(nil, dialer.SmuxOptions{Protocol: "smux"}); err == nil {
		t.Fatal("expected error for nil parent dialer")
	}

	// FullCone ListenPacket(ctx, "") must default destination to muxDestination on first write.
	addr := startTestSingMuxServer(t, testSingMuxServerOpts{}, nil, nil)
	s := &Smux{Dialer: &countingDialer{addr: addr}, Protocol: "smux"}
	defer s.Disconnect()
	pc, err := s.ListenPacket(context.Background(), "")
	if err != nil {
		t.Fatalf("ListenPacket empty addr: %v", err)
	}
	defer pc.Close()
	if _, err := pc.WriteTo([]byte("ping"), &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 53}); err != nil {
		t.Fatalf("WriteTo on empty-addr PacketConn failed: %v", err)
	}

	// Brutal with MinSpare>0 must never pre-warm extra competing Brutal TCP sessions.
	bAddr := startTestSingMuxServer(t, testSingMuxServerOpts{brutalEnabled: true, brutalRecvBPS: 12_500_000}, nil, nil)
	bParent := &countingDialer{addr: bAddr}
	bDialer := &Smux{
		Dialer:   bParent,
		Protocol: "smux",
		MinSpare: 2,
		Brutal:   BrutalConfig{Enabled: true, SendBPS: 12_500_000, ReceiveBPS: 12_500_000},
	}
	if err := bDialer.Connect(); err != nil {
		t.Fatal(err)
	}
	defer bDialer.Disconnect()
	time.Sleep(50 * time.Millisecond)
	if dc := bParent.dialCount.Load(); dc != 0 {
		t.Fatalf("Brutal Connect pre-warmed %d spare sessions, want 0", dc)
	}

	// Brutal exchange rejecting zero serverReceiveBPS.
	zAddr := startTestSingMuxServer(t, testSingMuxServerOpts{brutalEnabled: true, brutalRecvBPS: 0}, nil, nil)
	zDialer := &Smux{
		Dialer:   &countingDialer{addr: zAddr},
		Protocol: "smux",
		Brutal:   BrutalConfig{Enabled: true, SendBPS: 12_500_000, ReceiveBPS: 12_500_000},
	}
	defer zDialer.Disconnect()
	if _, err := zDialer.DialContext(context.Background(), "tcp", "1.2.3.4:80"); err == nil {
		t.Fatal("expected brutal exchange error on zero serverReceiveBPS")
	}

	// h2mux SetReadDeadline/SetWriteDeadline must be independent: clearing write
	// deadline must not clear an active read deadline.
	hAddr := startTestSingMuxServer(t, testSingMuxServerOpts{}, nil, nil)
	hDialer := &Smux{Dialer: &countingDialer{addr: hAddr}, Protocol: "h2mux"}
	defer hDialer.Disconnect()
	hc, err := hDialer.DialContext(context.Background(), "tcp", "1.2.3.4:80")
	if err != nil {
		t.Fatalf("h2mux DialContext: %v", err)
	}
	defer hc.Close()
	_ = hc.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	_ = hc.SetWriteDeadline(time.Time{})
	var rb [4]byte
	if _, err := hc.Read(rb[:]); err == nil {
		t.Fatal("expected read timeout even after clearing write deadline")
	}
}

func TestSmuxLinkBrutalExplicitFalse(t *testing.T) {
	lc, err := ParseURL("smux://?brutal=0&up=100&down=100")
	if err != nil {
		t.Fatal(err)
	}
	if lc.Options.Brutal {
		t.Fatalf("expected Brutal=false when brutal=0 explicitly set, got %+v", lc.Options)
	}
}
