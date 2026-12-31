package smux

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// TestKeepAliveDeliversNOPFrames verifies that cmdNOP (sid == 0) frames
// actually reach the wire instead of getting trapped in shaperQueue.
func TestKeepAliveDeliversNOPFrames(t *testing.T) {
	c1, c2 := net.Pipe()
	t.Cleanup(func() {
		c1.Close()
		c2.Close()
	})

	cfg := *DefaultConfig
	cfg.KeepAliveInterval = 15 * time.Millisecond
	cfg.KeepAliveTimeout = 0
	cli, err := Client(c1, &cfg)
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	t.Cleanup(func() { cli.Close() })

	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	var hdr rawHeader
	for i := 0; i < 3; i++ {
		if _, err := io.ReadFull(c2, hdr[:]); err != nil {
			t.Fatalf("reading NOP #%d from wire: %v", i, err)
		}
		if hdr.Cmd() != cmdNOP || hdr.StreamID() != 0 || hdr.Length() != 0 {
			t.Fatalf("unexpected frame #%d: cmd=%d sid=%d len=%d", i, hdr.Cmd(), hdr.StreamID(), hdr.Length())
		}
	}
	if got := cli.sq.Len(); got != 0 {
		t.Fatalf("shaperQueue retained %d requests after delivering NOPs", got)
	}
}

// TestSendLoopDrainsLargeBurstWithoutDeadlock verifies that sendLoop drains
// bursts exceeding both maxWriteBatchFrames (16) and maxShaperSize (1024)
// without stranding frames or deadlocking with shaperLoop.
func TestSendLoopDrainsLargeBurstWithoutDeadlock(t *testing.T) {
	c1, c2 := net.Pipe()
	srvCfg := *DefaultConfig
	srvCfg.KeepAliveDisabled = true
	srvCfg.MaxReceiveBuffer = 8 * 1024 * 1024
	srvCfg.MaxStreamBuffer = 4 * 1024 * 1024
	srv, err := Server(c2, &srvCfg)
	if err != nil {
		t.Fatalf("Server: %v", err)
	}
	cliCfg := *DefaultConfig
	cliCfg.KeepAliveDisabled = true
	cliCfg.MaxReceiveBuffer = 8 * 1024 * 1024
	cliCfg.MaxStreamBuffer = 4 * 1024 * 1024
	cli, err := Client(c1, &cliCfg)
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	t.Cleanup(func() {
		cli.Close()
		srv.Close()
	})

	// 64 streams * 25 small writes = 1600 frames (> maxShaperSize 1024).
	const (
		numStreams      = 64
		writesPerStream = 25
	)
	payload := make([]byte, 16)
	binary.LittleEndian.PutUint64(payload, 0xdeadbeefcafebabe)

	var srvWG sync.WaitGroup
	srvErrCh := make(chan error, numStreams)
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for i := 0; i < numStreams; i++ {
			st, err := srv.AcceptStream()
			if err != nil {
				srvErrCh <- fmt.Errorf("AcceptStream #%d: %w", i, err)
				return
			}
			srvWG.Add(1)
			go func(st *Stream) {
				defer srvWG.Done()
				defer st.Close()
				want := writesPerStream * len(payload)
				buf := make([]byte, want)
				if _, err := io.ReadFull(st, buf); err != nil {
					srvErrCh <- fmt.Errorf("stream %d ReadFull: %w", st.ID(), err)
				}
			}(st)
		}
	}()

	done := make(chan struct{})
	var cliErrCh = make(chan error, numStreams)
	go func() {
		var wg sync.WaitGroup
		for i := 0; i < numStreams; i++ {
			st, err := cli.OpenStream()
			if err != nil {
				cliErrCh <- fmt.Errorf("OpenStream #%d: %w", i, err)
				continue
			}
			wg.Add(1)
			go func(st *Stream) {
				defer wg.Done()
				defer st.Close()
				for j := 0; j < writesPerStream; j++ {
					if _, err := st.Write(payload); err != nil {
						cliErrCh <- fmt.Errorf("stream %d write #%d: %w", st.ID(), j, err)
						return
					}
				}
			}(st)
		}
		wg.Wait()
		srvWG.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("sendLoop stalled or deadlocked under burst exceeding maxShaperSize")
	}
	close(cliErrCh)
	close(srvErrCh)
	for err := range cliErrCh {
		t.Fatal(err)
	}
	for err := range srvErrCh {
		t.Fatal(err)
	}
}

// TestHalfClosePreservesUnreadBufferedData verifies that receiving cmdPSH +
// cmdFIN on a locally half-closed stream does not recycle unread buffers before
// the local reader consumes them, and still removes the stream once drained.
func TestHalfClosePreservesUnreadBufferedData(t *testing.T) {
	for _, version := range []int{1, 2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			for _, tc := range []struct {
				name            string
				closeWriteFirst bool
			}{
				{name: "CloseWriteBeforeRemoteDataAndFIN", closeWriteFirst: true},
				{name: "CloseWriteAfterRemoteDataAndFIN", closeWriteFirst: false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					c1, c2 := net.Pipe()
					srvCfg := *DefaultConfig
					srvCfg.Version = version
					srvCfg.KeepAliveDisabled = true
					srv, err := Server(c2, &srvCfg)
					if err != nil {
						t.Fatalf("Server: %v", err)
					}
					cliCfg := *DefaultConfig
					cliCfg.Version = version
					cliCfg.KeepAliveDisabled = true
					cli, err := Client(c1, &cliCfg)
					if err != nil {
						t.Fatalf("Client: %v", err)
					}
					t.Cleanup(func() {
						cli.Close()
						srv.Close()
					})

					acceptCh := make(chan *Stream, 1)
					go func() {
						st, err := srv.AcceptStream()
						if err == nil {
							acceptCh <- st
						}
					}()

					clientStream, err := cli.OpenStream()
					if err != nil {
						t.Fatalf("OpenStream: %v", err)
					}
					serverStream := <-acceptCh

					if tc.closeWriteFirst {
						if err := clientStream.CloseWrite(); err != nil {
							t.Fatalf("CloseWrite: %v", err)
						}
						// Server observes client's FIN.
						if _, err := io.ReadAll(serverStream); err != nil {
							t.Fatalf("server ReadAll: %v", err)
						}
					}

					// Server sends response payload and immediately closes (cmdPSH + cmdFIN).
					want := bytes.Repeat([]byte("tail-response-data!"), 128)
					if _, err := serverStream.Write(want); err != nil {
						t.Fatalf("server Write: %v", err)
					}
					if err := serverStream.Close(); err != nil {
						t.Fatalf("server Close: %v", err)
					}

					// Wait for client's recvLoop to ingest both cmdPSH and cmdFIN
					// before the client starts reading.
					select {
					case <-clientStream.chFinEvent:
					case <-time.After(2 * time.Second):
						t.Fatal("timed out waiting for remote FIN")
					}

					if !tc.closeWriteFirst {
						if err := clientStream.CloseWrite(); err != nil {
							t.Fatalf("CloseWrite: %v", err)
						}
					}

					// Local reader must receive the entire payload intact before EOF.
					got, err := io.ReadAll(clientStream)
					if err != nil {
						t.Fatalf("client ReadAll: %v", err)
					}
					if !bytes.Equal(got, want) {
						t.Fatalf("client read %d bytes, want %d bytes", len(got), len(want))
					}

					// Once drained, half-close cleanup must remove the stream.
					if n := cli.NumStreams(); n != 0 {
						t.Fatalf("cli.NumStreams() = %d after draining half-closed stream, want 0", n)
					}
				})
			}
		})
	}
}

type shortWriteRWC struct {
	io.ReadWriteCloser
	maxChunk int
}

func (c *shortWriteRWC) Write(p []byte) (int, error) {
	if len(p) > c.maxChunk {
		return c.ReadWriteCloser.Write(p[:c.maxChunk])
	}
	return c.ReadWriteCloser.Write(p)
}

func TestSendLoopHandlesShortWriteWithNilErrAndDeadlinePastWakesAll(t *testing.T) {
	// 1. sendLoop must write full frames even when underlying conn returns short writes with err == nil.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	cfg := *DefaultConfig
	cfg.KeepAliveDisabled = true
	cli, err := Client(&shortWriteRWC{ReadWriteCloser: c1, maxChunk: 5}, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv, err := Server(c2, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	acceptCh := make(chan *Stream, 1)
	go func() {
		st, err := srv.AcceptStream()
		if err == nil {
			acceptCh <- st
		}
	}()
	cst, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer cst.Close()
	sst := <-acceptCh
	defer sst.Close()

	want := bytes.Repeat([]byte("SHORTWRITE"), 100)
	go func() {
		_, _ = cst.Write(want)
		_ = cst.CloseWrite()
	}()
	got, err := io.ReadAll(sst)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("short-write roundtrip got %d bytes err=%v, want %d bytes", len(got), err, len(want))
	}

	// 2. smuxDeadline.set(past) must close prior d.ch so ALL concurrent waiters wake.
	var d smuxDeadline
	d.set(time.Now().Add(time.Hour))
	ch, expired := d.wait()
	if expired || ch == nil {
		t.Fatalf("expected live deadline channel, got expired=%v ch=%v", expired, ch)
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-ch
		}()
	}
	d.set(time.Now().Add(-time.Second))
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("smuxDeadline.set(past) did not wake all concurrent waiters")
	}
}
