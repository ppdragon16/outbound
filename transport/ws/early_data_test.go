package ws

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/gorilla/websocket"
)

type stdTCPDialer struct{}

func (stdTCPDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}
func (stdTCPDialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}
func (stdTCPDialer) Connect() error    { return nil }
func (stdTCPDialer) Disconnect() error { return nil }
func (stdTCPDialer) Alive() bool       { return true }

func TestEarlyDataHeaderSplitAndCancelledDialContext(t *testing.T) {
	for _, tc := range []struct {
		name       string
		path       string
		headerName string
	}{
		{"default Sec-WebSocket-Protocol", "/ws?ed=4&foo=bar", "Sec-WebSocket-Protocol"},
		{"custom eh header", "/ws?ed=4&eh=X-Early-Data", "X-Early-Data"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotPath := make(chan string, 1)
			gotQuery := make(chan string, 1)
			gotED := make(chan []byte, 1)
			gotRest := make(chan []byte, 1)

			upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath <- r.URL.Path
				gotQuery <- r.URL.RawQuery
				edRaw := r.Header.Get(tc.headerName)
				ed, err := base64.RawURLEncoding.DecodeString(edRaw)
				if err != nil {
					t.Errorf("decode early data %q: %v", edRaw, err)
					return
				}
				gotED <- ed
				c, err := upgrader.Upgrade(w, r, nil)
				if err != nil {
					t.Errorf("upgrade: %v", err)
					return
				}
				defer c.Close()
				_, msg, err := c.ReadMessage()
				if err != nil {
					t.Errorf("read remainder: %v", err)
					return
				}
				gotRest <- msg
				_ = c.WriteMessage(websocket.BinaryMessage, []byte("ack"))
			}))
			defer srv.Close()

			host := strings.TrimPrefix(srv.URL, "http://")
			cfg := &WsConfig{
				Scheme:   "ws",
				Host:     host,
				Path:     tc.path,
				Hostname: host,
			}
			d, err := cfg.Dialer(&dialer.ExtraOption{}, stdTCPDialer{})
			if err != nil {
				t.Fatal(err)
			}

			// Cancel the dial ctx immediately after DialContext returns;
			// the lazy dial on Write must still succeed.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			conn, err := d.DialContext(ctx, "tcp", host)
			cancel()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()

			// Concurrent Read before Write must wake once Write dials.
			readRes := make(chan string, 1)
			go func() {
				buf := make([]byte, 32)
				n, err := conn.Read(buf)
				if err != nil {
					readRes <- "ERR:" + err.Error()
					return
				}
				readRes <- string(buf[:n])
			}()
			time.Sleep(15 * time.Millisecond)

			payload := []byte("ABCDEFGH")
			if n, err := conn.Write(payload); err != nil || n != len(payload) {
				t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(payload))
			}

			if p := <-gotPath; p != "/ws" {
				t.Fatalf("path = %q, want /ws", p)
			}
			if q := <-gotQuery; strings.Contains(q, "ed=") || strings.Contains(q, "eh=") {
				t.Fatalf("query leaked early data params: %q", q)
			}
			if ed := <-gotED; !bytes.Equal(ed, []byte("ABCD")) {
				t.Fatalf("early data = %q, want ABCD", ed)
			}
			if rest := <-gotRest; !bytes.Equal(rest, []byte("EFGH")) {
				t.Fatalf("remainder = %q, want EFGH", rest)
			}
			if got := <-readRes; got != "ack" {
				t.Fatalf("concurrent Read = %q, want ack", got)
			}
		})
	}
}

func TestEarlyDataReadDeadlineAndCloseBeforeWrite(t *testing.T) {
	cfg := &WsConfig{
		Scheme:       "ws",
		Host:         "127.0.0.1:1",
		Path:         "/ws",
		MaxEarlyData: 2048,
	}
	d, err := cfg.Dialer(&dialer.ExtraOption{}, stdTCPDialer{})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	buf := make([]byte, 8)
	if _, err := conn.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	errCh := make(chan error, 1)
	go func() {
		_, err := conn.Read(buf)
		errCh <- err
	}()
	time.Sleep(15 * time.Millisecond)
	_ = conn.Close()
	if err := <-errCh; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed, got %v", err)
	}
}

func TestEarlyDataExpiredWriteDeadlineDoesNotPoisonConn(t *testing.T) {
	cfg := &WsConfig{
		Scheme:       "ws",
		Host:         "127.0.0.1:1",
		Path:         "/ws",
		MaxEarlyData: 2048,
	}
	d, err := cfg.Dialer(&dialer.ExtraOption{}, stdTCPDialer{})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	_ = conn.SetWriteDeadline(time.Now().Add(-time.Second))
	if _, err := conn.Write([]byte("hi")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded, got %v", err)
	}
	ec := conn.(*earlyDataConn)
	if ec.dialed.Load() {
		t.Fatal("expired pre-dial writeDeadline must not poison earlyDataConn")
	}
}

func TestEarlyDataCloseAbortsStalledUpgradeAndRejectsBadUTLS(t *testing.T) {
	// 1. Invalid UtlsImitate with TlsImplementation="utls" must fail closed.
	badCfg := &WsConfig{Scheme: "wss", Host: "example.com:443", Path: "/ws"}
	if _, err := badCfg.Dialer(&dialer.ExtraOption{TlsImplementation: "utls", UtlsImitate: "no_such_fp"}, stdTCPDialer{}); err == nil {
		t.Fatal("expected error for invalid UtlsImitate with TlsImplementation=utls")
	}

	// 2. Close() during stalled HTTP Upgrade must abort promptly instead of waiting 15s.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		close(accepted)
		buf := make([]byte, 1024)
		for {
			if _, err := c.Read(buf); err != nil {
				return
			}
		}
	}()

	cfg := &WsConfig{
		Scheme:       "ws",
		Host:         ln.Addr().String(),
		Path:         "/ws",
		MaxEarlyData: 64,
	}
	d, err := cfg.Dialer(&dialer.ExtraOption{}, stdTCPDialer{})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	writeDone := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("hello"))
		writeDone <- err
	}()
	<-accepted
	start := time.Now()
	_ = conn.Close()
	<-writeDone
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Close took %v during stalled HTTP upgrade, expected prompt abort", elapsed)
	}
}
