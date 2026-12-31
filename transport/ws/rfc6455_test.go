package ws

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/internal/wstest"
	"github.com/daeuniverse/outbound/pool"
)

func dialTestWS(t *testing.T, srvURL string) *conn {
	t.Helper()
	host := strings.TrimPrefix(srvURL, "http://")
	cfg := &WsConfig{Scheme: "ws", Host: host, Path: "/ws", Hostname: host}
	d, err := cfg.Dialer(nil, stdTCPDialer{})
	if err != nil {
		t.Fatalf("Dialer: %v", err)
	}
	c, err := d.DialContext(context.Background(), "tcp", host)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	return c.(*conn)
}

func TestRFC6455PayloadSizesAndCallerImmutability(t *testing.T) {
	sizes := []int{1, 7, 125, 126, 1024, 16384, maxWriteFramePayload, maxWriteFramePayload + 1, 150000}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := wstest.Upgrade(w, r)
		if err != nil {
			t.Errorf("upgrade: %v", err)
			return
		}
		defer c.Close()
		for {
			op, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			if op != wstest.OpBinary {
				t.Errorf("opcode = %d, want binary", op)
				return
			}
			if err := c.WriteMessage(wstest.OpBinary, msg); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	wc := dialTestWS(t, srv.URL)
	defer wc.Close()

	for _, sz := range sizes {
		payload := make([]byte, sz)
		for i := range payload {
			payload[i] = byte(i*31 + 7)
		}
		orig := append([]byte(nil), payload...)

		n, err := wc.Write(payload)
		if err != nil || n != sz {
			t.Fatalf("size=%d: Write = (%d, %v)", sz, n, err)
		}
		if !bytes.Equal(payload, orig) {
			t.Fatalf("size=%d: Write mutated caller slice", sz)
		}

		got := make([]byte, sz)
		if _, err := io.ReadFull(wc, got); err != nil {
			t.Fatalf("size=%d: ReadFull: %v", sz, err)
		}
		if !bytes.Equal(got, orig) {
			t.Fatalf("size=%d: echoed payload mismatch", sz)
		}

		// Idle conn must retain zero read buffer memory after draining frame.
		wc.readMu.Lock()
		hasBuf := wc.rbuf != nil
		wc.readMu.Unlock()
		if hasBuf {
			t.Fatalf("size=%d: idle conn retained pooled read buffer", sz)
		}
	}
}

func TestRFC6455FragmentationInterleavedPingPongAndClose(t *testing.T) {
	pongCh := make(chan []byte, 1)
	closeCh := make(chan []byte, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := wstest.Upgrade(w, r)
		if err != nil {
			t.Errorf("upgrade: %v", err)
			return
		}
		defer c.Close()

		// Empty binary frame (must be skipped transparently by client Read).
		if err := c.WriteFrame(true, wstest.OpBinary, nil); err != nil {
			return
		}
		// Fragmented message with interleaved Ping and unsolicited Pong.
		if err := c.WriteFrame(false, wstest.OpBinary, []byte("part1-")); err != nil {
			return
		}
		if err := c.WriteFrame(true, wstest.OpPing, []byte("ping-body")); err != nil {
			return
		}
		if err := c.WriteFrame(false, wstest.OpContinuation, []byte("part2-")); err != nil {
			return
		}
		if err := c.WriteFrame(true, wstest.OpPong, []byte("ignored")); err != nil {
			return
		}
		if err := c.WriteFrame(true, wstest.OpContinuation, []byte("part3")); err != nil {
			return
		}
		// Send normal close frame (1000).
		closePayload := binary.BigEndian.AppendUint16(nil, 1000)
		if err := c.WriteFrame(true, wstest.OpClose, closePayload); err != nil {
			return
		}

		// Read client's Pong and Close reply frames.
		for range 2 {
			_, op, data, err := c.ReadFrame()
			if err != nil {
				return
			}
			switch op {
			case wstest.OpPong:
				pongCh <- data
			case wstest.OpClose:
				closeCh <- data
			}
		}
	}))
	defer srv.Close()

	wc := dialTestWS(t, srv.URL)
	defer wc.Close()

	all, err := io.ReadAll(wc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(all) != "part1-part2-part3" {
		t.Fatalf("got %q, want %q", all, "part1-part2-part3")
	}

	select {
	case p := <-pongCh:
		if string(p) != "ping-body" {
			t.Fatalf("pong payload = %q, want %q", p, "ping-body")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("did not receive Pong reply")
	}

	select {
	case cl := <-closeCh:
		if len(cl) != 2 || binary.BigEndian.Uint16(cl) != 1000 {
			t.Fatalf("close reply = %x, want 03e8", cl)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("did not receive Close reply")
	}
}

func TestHandshakePipelinedBytesAndLargeResponseHeaders(t *testing.T) {
	// Raw TCP server that sends >4 KiB of HTTP response headers AND appends
	// the first WebSocket binary frame in the very same write.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()

		buf := make([]byte, 4096)
		n, err := raw.Read(buf)
		if err != nil {
			return
		}
		var secKey string
		for line := range strings.SplitSeq(string(buf[:n]), "\r\n") {
			if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Sec-WebSocket-Key") {
				secKey = strings.TrimSpace(v)
				break
			}
		}
		h := sha1.New()
		_, _ = io.WriteString(h, secKey+wsGUID)
		accept := base64.StdEncoding.EncodeToString(h.Sum(nil))

		var resp bytes.Buffer
		resp.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
		resp.WriteString("Upgrade: websocket\r\n")
		resp.WriteString("Connection: keep-alive, Upgrade\r\n")
		resp.WriteString("Sec-WebSocket-Accept: " + accept + "\r\n")
		// Push headers past 4 KiB to exercise pooled response buffer growth.
		for range 80 {
			resp.WriteString("X-Padding: " + strings.Repeat("a", 60) + "\r\n")
		}
		resp.WriteString("\r\n")
		// Coalesce a server-to-client Binary frame right after \r\n\r\n.
		payload := []byte("pipelined-after-101")
		resp.WriteByte(finBit | opBinary)
		resp.WriteByte(byte(len(payload)))
		resp.Write(payload)

		_, _ = raw.Write(resp.Bytes())
	}()

	host := ln.Addr().String()
	cfg := &WsConfig{Scheme: "ws", Host: host, Path: "/pipe", Hostname: host}
	d, err := cfg.Dialer(nil, stdTCPDialer{})
	if err != nil {
		t.Fatal(err)
	}
	c, err := d.DialContext(context.Background(), "tcp", host)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer c.Close()

	got := make([]byte, len("pipelined-after-101"))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(got) != "pipelined-after-101" {
		t.Fatalf("got %q, want pipelined-after-101", got)
	}

	wc := c.(*conn)
	wc.readMu.Lock()
	retained := wc.rbuf != nil
	wc.readMu.Unlock()
	if retained {
		t.Fatal("pooled handshake leftover buffer was not returned after draining")
	}
}

func TestHandshakeRejectsInvalidResponses(t *testing.T) {
	cases := []struct {
		name string
		resp string
	}{
		{"403_forbidden", "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"},
		{"wrong_accept", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: invalid==\r\n\r\n"},
		{"missing_upgrade", "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: invalid==\r\n\r\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()

			go func() {
				buf := make([]byte, 2048)
				_, _ = c2.Read(buf)
				_, _ = io.WriteString(c2, tc.resp)
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := handshake(ctx, c1, "/", "example.com", nil)
			if !errors.Is(err, ErrBadHandshake) {
				t.Fatalf("handshake err = %v, want ErrBadHandshake", err)
			}
		})
	}
}

func TestRFC6455ProtocolErrorRejection(t *testing.T) {
	cases := []struct {
		name    string
		frame   []byte
		wantErr error
	}{
		{"masked_server", []byte{finBit | opBinary, maskBit | 1, 1, 2, 3, 4, 'a'}, errMaskedServer},
		{"rsv_bits", []byte{finBit | 0x40 | opBinary, 1, 'a'}, errReservedBits},
		{"fragmented_ping", []byte{opPing, 0}, errBadControl},
		{"oversized_ping", []byte{finBit | opPing, 126, 0, 126}, errBadControl},
		{"unexpected_continuation", []byte{finBit | opContinuation, 1, 'a'}, errBadFragment},
		{"msb_set_64bit_len", []byte{finBit | opBinary, 127, 0x80, 0, 0, 0, 0, 0, 0, 1}, errInvalidLength},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			defer c2.Close()
			wc := newConn(c1, nil, 0, 0)
			defer wc.Close()

			go func() {
				_, _ = c2.Write(tc.frame)
			}()

			buf := make([]byte, 16)
			_, err := wc.Read(buf)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Read err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestConnCloseConcurrentWithReadWriteAndPoolBalanced(t *testing.T) {
	// Verify concurrent Read/Write/Close never races or leaks pooled buffers.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := wstest.Upgrade(w, r)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			_, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			if err := c.WriteMessage(wstest.OpBinary, msg); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	var before pool.StatsSnapshot
	pool.PoolStats(&before)
	var beforeGets, beforePuts int64
	for i := range before {
		beforeGets += int64(before[i].Gets)
		beforePuts += int64(before[i].Puts)
	}

	for range 10 {
		wc := dialTestWS(t, srv.URL)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			buf := make([]byte, 512)
			for {
				if _, err := wc.Read(buf); err != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			msg := bytes.Repeat([]byte("z"), 300)
			for range 16 {
				if _, err := wc.Write(msg); err != nil {
					return
				}
			}
		}()
		time.Sleep(2 * time.Millisecond)
		_ = wc.Close()
		wg.Wait()

		wc.readMu.Lock()
		leaked := wc.rbuf != nil
		wc.readMu.Unlock()
		if leaked {
			t.Fatal("Close left rbuf unreturned")
		}
	}

	var after pool.StatsSnapshot
	pool.PoolStats(&after)
	var afterGets, afterPuts int64
	for i := range after {
		afterGets += int64(after[i].Gets)
		afterPuts += int64(after[i].Puts)
	}
	deltaGets := afterGets - beforeGets
	deltaPuts := afterPuts - beforePuts
	if deltaGets == 0 {
		t.Fatal("expected outbound/pool buffers to be used by transport/ws")
	}
	if deltaGets != deltaPuts {
		t.Fatalf("pool imbalance: gets=%d puts=%d", deltaGets, deltaPuts)
	}
}

func benchmarkWSRoundTrip(b *testing.B, payloadSize int) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := wstest.Upgrade(w, r)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			_, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			if err := c.WriteMessage(wstest.OpBinary, msg); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	cfg := &WsConfig{Scheme: "ws", Host: host, Path: "/ws", Hostname: host}
	d, err := cfg.Dialer(nil, stdTCPDialer{})
	if err != nil {
		b.Fatal(err)
	}
	c, err := d.DialContext(context.Background(), "tcp", host)
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()

	payload := bytes.Repeat([]byte("a"), payloadSize)
	recv := make([]byte, payloadSize)
	b.SetBytes(int64(payloadSize * 2))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.Write(payload); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(c, recv); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWSConnRoundTrip4K(b *testing.B)  { benchmarkWSRoundTrip(b, 4096) }
func BenchmarkWSConnRoundTrip16K(b *testing.B) { benchmarkWSRoundTrip(b, 16384) }

type discardRawConn struct{ net.Conn }

func (discardRawConn) Write(p []byte) (int, error) { return len(p), nil }

type loopFrameReader struct {
	net.Conn
	frame []byte
	off   int
}

func (r *loopFrameReader) Read(p []byte) (int, error) {
	if r.off >= len(r.frame) {
		r.off = 0
	}
	n := copy(p, r.frame[r.off:])
	r.off += n
	return n, nil
}

func BenchmarkWSConnClientWrite16K(b *testing.B) {
	wc := newConn(discardRawConn{}, nil, 0, 0)
	payload := bytes.Repeat([]byte("w"), 16384)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := wc.Write(payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWSConnClientRead16K(b *testing.B) {
	const sz = 16384
	frame := make([]byte, 4+sz)
	frame[0] = finBit | opBinary
	frame[1] = 126
	binary.BigEndian.PutUint16(frame[2:4], sz)
	wc := newConn(&loopFrameReader{frame: frame}, nil, 0, 0)
	dst := make([]byte, sz)
	b.SetBytes(sz)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := io.ReadFull(wc, dst); err != nil {
			b.Fatal(err)
		}
	}
}

func TestRFC6455HardeningRegressions(t *testing.T) {
	t.Run("relative_path_prepends_slash", func(t *testing.T) {
		cfg := &WsConfig{Scheme: "ws", Host: "example.com:80", Path: "custom?ed=64", Hostname: "example.com"}
		d, err := cfg.Dialer(nil, stdTCPDialer{})
		if err != nil {
			t.Fatal(err)
		}
		if got := d.(*Ws).reqURI; got != "/custom" {
			t.Fatalf("reqURI = %q, want /custom", got)
		}
	})

	t.Run("mid_header_timeout_preserves_framing", func(t *testing.T) {
		p1, p2 := net.Pipe()
		defer p1.Close()
		defer p2.Close()
		wc := newConn(p1, nil, 0, 0)
		go func() {
			_, _ = p2.Write([]byte{finBit | opBinary})
			time.Sleep(60 * time.Millisecond)
			_, _ = p2.Write([]byte{2, 'o', 'k'})
		}()
		_ = wc.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
		var out [2]byte
		if _, err := wc.Read(out[:]); !errors.Is(err, errDeadlineExceededForTest) {
			if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				t.Fatalf("expected timeout on partial header, got %v", err)
			}
		}
		_ = wc.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(wc, out[:]); err != nil || string(out[:]) != "ok" {
			t.Fatalf("ReadFull after partial header timeout = (%q, %v), want (\"ok\", nil)", out[:], err)
		}
	})

	t.Run("truncated_eof_returns_unexpected_eof", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			data []byte
		}{
			{"after_2b_ext16", []byte{finBit | opBinary, 126}},
			{"mid_control", []byte{finBit | opPing, 4, 'a'}},
			{"truncated_body", []byte{finBit | opBinary, 4, 'a', 'b'}},
			{"unterminated_fragment", []byte{opBinary, 2, 'a', 'b'}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				p1, p2 := net.Pipe()
				defer p1.Close()
				wc := newConn(p1, nil, 0, 0)
				go func() {
					_, _ = p2.Write(tc.data)
					_ = p2.Close()
				}()
				_, err := io.ReadAll(wc)
				if !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("%s: got %v, want io.ErrUnexpectedEOF", tc.name, err)
				}
			})
		}
	})

	t.Run("reject_extended_control_length_and_post_close", func(t *testing.T) {
		p1, p2 := net.Pipe()
		defer p1.Close()
		defer p2.Close()
		wc := newConn(p1, nil, 0, 0)
		go func() {
			_, _ = p2.Write([]byte{finBit | opPing, 126, 0, 2, 'h', 'i'})
		}()
		var b [4]byte
		if _, err := wc.Read(b[:]); !errors.Is(err, errBadControl) {
			t.Fatalf("expected errBadControl for extended control len, got %v", err)
		}
		wc.readMu.Lock()
		hasBuf := wc.rbuf != nil
		wc.readMu.Unlock()
		if hasBuf {
			t.Fatal("fatal protocol error retained rbuf")
		}

		// Post-Close-frame Read returns io.EOF repeatedly; Write returns net.ErrClosed.
		q1, q2 := net.Pipe()
		defer q1.Close()
		defer q2.Close()
		wc2 := newConn(q1, nil, 0, 0)
		go func() {
			// Invalid status code 1005 must not be echoed verbatim.
			_, _ = q2.Write([]byte{finBit | opClose, 2, 0x03, 0xed})
			buf := make([]byte, 16)
			_, _ = q2.Read(buf)
		}()
		if _, err := wc2.Read(b[:]); !errors.Is(err, io.EOF) {
			t.Fatalf("first Read on Close: %v", err)
		}
		if _, err := wc2.Read(b[:]); !errors.Is(err, io.EOF) {
			t.Fatalf("second Read after Close frame: %v", err)
		}
		if _, err := wc2.Write([]byte("nope")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Write after Close frame: %v, want net.ErrClosed", err)
		}
	})

	t.Run("close_unblocks_with_err_closed_and_ping_no_deadlock", func(t *testing.T) {
		p1, p2 := net.Pipe()
		defer p2.Close()
		wc := newConn(p1, nil, 0, 0)
		rErr := make(chan error, 1)
		go func() {
			var b [4]byte
			_, err := wc.Read(b[:])
			rErr <- err
		}()
		time.Sleep(15 * time.Millisecond)
		_ = wc.Close()
		if err := <-rErr; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Read after Close() = %v, want net.ErrClosed", err)
		}

		// Blocked Write holding writeMu + incoming Ping must NOT deadlock Read.
		q1, q2 := net.Pipe()
		defer q1.Close()
		defer q2.Close()
		wc2 := newConn(q1, nil, 0, 0)
		wDone := make(chan struct{})
		go func() {
			defer close(wDone)
			_, _ = wc2.Write([]byte("blocked"))
		}()
		time.Sleep(15 * time.Millisecond)
		go func() {
			_, _ = q2.Write([]byte{finBit | opPing, 2, 'p', '1', finBit | opBinary, 2, 'o', 'k'})
		}()
		var out [2]byte
		_ = wc2.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := io.ReadFull(wc2, out[:]); err != nil || string(out[:]) != "ok" {
			t.Fatalf("Read during blocked Write+Ping failed: (%q, %v)", out[:], err)
		}
		_ = wc2.Close()
		<-wDone
	})

	t.Run("handshake_security_and_strict_headers", func(t *testing.T) {
		p1, p2 := net.Pipe()
		defer p1.Close()
		defer p2.Close()
		if _, err := handshake(context.Background(), p1, "/a\r\nX-Evil: 1", "h", nil); !errors.Is(err, ErrBadHandshake) {
			t.Fatalf("CRLF reqURI not rejected: %v", err)
		}
		var secKey [24]byte
		copy(secKey[:], "dGhlIHNhbXBsZSBub25jZQ==")
		accept := computeAcceptKey(secKey[:])
		dup := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + string(accept[:]) + "\r\nSec-WebSocket-Accept: " + string(accept[:])
		if err := validateHandshakeResponse([]byte(dup), accept[:]); !errors.Is(err, ErrBadHandshake) {
			t.Fatalf("duplicate Accept not rejected: %v", err)
		}
		ext := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + string(accept[:]) + "\r\nSec-WebSocket-Extensions: permessage-deflate"
		if err := validateHandshakeResponse([]byte(ext), accept[:]); !errors.Is(err, ErrBadHandshake) {
			t.Fatalf("unexpected Extensions not rejected: %v", err)
		}
	})
}

var errDeadlineExceededForTest = errors.New("unused")
