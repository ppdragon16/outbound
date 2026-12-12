package mux

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"
)

func benchTLSConfigs(tb testing.TB) (server, client *tls.Config) {
	tb.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mux-bench"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		tb.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}},
		&tls.Config{InsecureSkipVerify: true}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// frameServer speaks just enough of the mux wire protocol to drive a client
// session: for download it streams data frames after SessionStatusNew, for
// upload it consumes and discards data frames.
type frameServer struct {
	conn     net.Conn
	writeMu  sync.Mutex
	stop     chan struct{}
	download bool
	chunk    int
	wg       sync.WaitGroup
}

func newFrameServer(conn net.Conn, download bool, chunk int) *frameServer {
	return &frameServer{conn: conn, stop: make(chan struct{}), download: download, chunk: chunk}
}

func (s *frameServer) close() {
	close(s.stop)
	s.conn.Close()
	s.wg.Wait()
}

func (s *frameServer) writeFrame(id uint16, payload []byte) error {
	frame := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(frame[0:2], 4)
	binary.BigEndian.PutUint16(frame[2:4], id)
	frame[4] = byte(SessionStatusKeep)
	frame[5] = OptionData
	binary.BigEndian.PutUint16(frame[6:8], uint16(len(payload)))
	copy(frame[8:], payload)
	s.writeMu.Lock()
	_, err := s.conn.Write(frame)
	s.writeMu.Unlock()
	return err
}

func (s *frameServer) serve() {
	defer s.wg.Done()
	var hdr [6]byte
	for {
		if _, err := io.ReadFull(s.conn, hdr[:2]); err != nil {
			return
		}
		mLen := int(binary.BigEndian.Uint16(hdr[0:2]))
		if _, err := io.ReadFull(s.conn, hdr[2:6]); err != nil {
			return
		}
		id := binary.BigEndian.Uint16(hdr[2:4])
		status, opts := hdr[4], hdr[5]
		if mLen > 4 {
			if _, err := io.CopyN(io.Discard, s.conn, int64(mLen-4)); err != nil {
				return
			}
		}
		switch status {
		case SessionStatusNew:
			if s.download {
				s.wg.Add(1)
				go s.stream(id)
			}
		case SessionStatusKeep:
			if opts == OptionData {
				var l [2]byte
				if _, err := io.ReadFull(s.conn, l[:]); err != nil {
					return
				}
				if _, err := io.CopyN(io.Discard, s.conn, int64(binary.BigEndian.Uint16(l[:]))); err != nil {
					return
				}
			}
		case SessionStatusEnd:
			if s.download {
				return
			}
		}
	}
}

func (s *frameServer) stream(id uint16) {
	defer s.wg.Done()
	payload := make([]byte, s.chunk)
	for {
		select {
		case <-s.stop:
			return
		default:
		}
		if err := s.writeFrame(id, payload); err != nil {
			return
		}
	}
}

func benchMuxTransfer(b *testing.B, useTLS, download bool, chunk int) {
	b.Helper()
	serverTLS, clientTLS := (*tls.Config)(nil), (*tls.Config)(nil)
	if useTLS {
		serverTLS, clientTLS = benchTLSConfigs(b)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	type accepted struct {
		conn net.Conn
		err  error
	}
	ch := make(chan accepted, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil && serverTLS != nil {
			c = tls.Server(c, serverTLS)
		}
		ch <- accepted{c, err}
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	var conn net.Conn = raw
	if clientTLS != nil {
		conn = tls.Client(raw, clientTLS)
	}
	acc := <-ch
	if acc.err != nil {
		b.Fatal(acc.err)
	}
	srv := newFrameServer(acc.conn, download, chunk)
	srv.wg.Add(1)
	go srv.serve()
	defer srv.close()

	sess := newSession(conn, 0)
	st, err := sess.openStream("tcp", "203.0.113.1", 80)
	if err != nil {
		b.Fatal(err)
	}
	const block = 1 << 20
	transfer := func() error {
		if download {
			_, err := io.CopyN(io.Discard, st, block)
			return err
		}
		_, err := io.CopyN(st, zeroReader{}, block)
		return err
	}
	for i := 0; i < 8; i++ {
		if err := transfer(); err != nil {
			b.Fatal(err)
		}
	}
	b.SetBytes(block)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := transfer(); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	_ = st.Close()
}

// BenchmarkMuxE2E measures a real mux session transfer (1MiB blocks) over
// plain TCP and TLS, both directions, with the server emitting 4KiB/32KiB
// data frames, comparing the AdaptiveReader with direct reads.
func BenchmarkMuxE2E(b *testing.B) {
	for _, useTLS := range []bool{false, true} {
		for _, download := range []bool{true, false} {
			for _, chunk := range []int{4096, 32768} {
				transport := "plain"
				if useTLS {
					transport = "tls"
				}
				dir := "down"
				if !download {
					dir = "up"
				}
				name := fmt.Sprintf("%s/%s/%dB", transport, dir, chunk)
				b.Run(name, func(b *testing.B) { benchMuxTransfer(b, useTLS, download, chunk) })
			}
		}
	}
}

// TestSessionReadsPayloadThroughBuffer guards the buffered-read invariant:
// the header reader may already have buffered payload bytes, so the payload
// and the unknown-stream length must also be read through it. Before the fix
// this test stalled (payload read from the raw conn, bytes stuck in the
// reader's buffer).
func TestSessionReadsPayloadThroughBuffer(t *testing.T) {
	payload := bytes.Repeat([]byte{0xAB}, 8192)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	sess := newSession(client, 0)
	defer sess.Close()

	serverErr := make(chan error, 1)
	go func() {
		var hdr [6]byte
		for {
			if _, err := io.ReadFull(server, hdr[:2]); err != nil {
				serverErr <- err
				return
			}
			mLen := int(binary.BigEndian.Uint16(hdr[0:2]))
			if _, err := io.ReadFull(server, hdr[2:6]); err != nil {
				serverErr <- err
				return
			}
			if mLen > 4 {
				if _, err := io.CopyN(io.Discard, server, int64(mLen-4)); err != nil {
					serverErr <- err
					return
				}
			}
			if SessionStatus(hdr[4]) == SessionStatusNew {
				break
			}
		}
		frame := make([]byte, 8+len(payload))
		binary.BigEndian.PutUint16(frame[0:2], 4)
		copy(frame[2:4], hdr[2:4])
		frame[4] = byte(SessionStatusKeep)
		frame[5] = OptionData
		binary.BigEndian.PutUint16(frame[6:8], uint16(len(payload)))
		copy(frame[8:], payload)
		// One Write so it all lands in the reader's buffer behind the headers.
		_, err := server.Write(frame)
		serverErr <- err
	}()

	st, err := sess.openStream("tcp", "203.0.113.1", 80)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("read payload: %v (payload bytes were probably stranded in the header reader)", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %d bytes, want %d", len(got), len(payload))
	}
}
