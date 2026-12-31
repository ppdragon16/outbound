package yamux

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHeaderEncodingMatchesSpec(t *testing.T) {
	h := makeHeader(typeWindowUpdate, flagSYN|flagACK, 0x01020304, 0x05060708)
	want := []byte{
		0x00,       // version
		0x01,       // typeWindowUpdate
		0x00, 0x03, // flags SYN|ACK
		0x01, 0x02, 0x03, 0x04, // streamID
		0x05, 0x06, 0x07, 0x08, // length
	}
	if !bytes.Equal(h[:], want) {
		t.Fatalf("header = %x, want %x", h[:], want)
	}
	if h.version() != protoVersion || h.msgType() != typeWindowUpdate || h.flags() != flagSYN|flagACK ||
		h.streamID() != 0x01020304 || h.length() != 0x05060708 {
		t.Fatalf("header decode mismatch")
	}
	if binary.BigEndian.Uint32(h[4:8]) != 0x01020304 {
		t.Fatal("streamID not big-endian")
	}
}

func startTCPPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cCh := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			cCh <- c
		}
	}()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c2 := <-cCh
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})
	return c1, c2
}

func TestYamuxConcurrentStreamsLargeTransferAndCallbacks(t *testing.T) {
	c1, c2 := startTCPPair(t)
	srv := Server(c2)
	defer srv.Close()
	cli := Client(c1)
	defer cli.Close()

	var idleFired atomic.Int32
	cli.SetOnIdle(func() {
		idleFired.Add(1)
	})

	go func() {
		for {
			st, err := srv.AcceptStream()
			if err != nil {
				return
			}
			go func(st *Stream) {
				defer st.Close()
				_, _ = io.Copy(st, st)
			}(st)
		}
	}()

	// Ping round-trip.
	if _, err := cli.Ping(2 * time.Second); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	// 16 concurrent streams each echoing 128 KiB (2 MiB total, crosses WindowUpdate).
	const streams = 16
	const size = 128 * 1024
	var wg sync.WaitGroup
	errCh := make(chan error, streams)
	for i := range streams {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			st, err := cli.OpenStream()
			if err != nil {
				errCh <- err
				return
			}
			defer st.Close()
			if st.ID()%2 != 1 {
				errCh <- errors.New("client stream ID must be odd")
				return
			}
			payload := make([]byte, size)
			_, _ = rand.Read(payload)
			payload[0] = byte(idx)
			wErr := make(chan error, 1)
			go func() {
				_, err := st.Write(payload)
				wErr <- err
			}()
			got := make([]byte, size)
			if _, err := io.ReadFull(st, got); err != nil {
				errCh <- err
				return
			}
			if err := <-wErr; err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(got, payload) {
				errCh <- errors.New("echo payload mismatch")
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if idleFired.Load() == 0 {
		t.Fatal("expected OnIdle callback to fire after all streams closed")
	}

	// >1 MiB single-stream transfer verifying WindowUpdate flow control.
	big := make([]byte, 1200*1024)
	_, _ = rand.Read(big)
	st, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = st.Write(big)
		_ = st.CloseWrite()
	}()
	gotBig, err := io.ReadAll(st)
	_ = st.Close()
	if err != nil {
		t.Fatalf("ReadAll big: %v", err)
	}
	if !bytes.Equal(gotBig, big) {
		t.Fatal("big payload mismatch")
	}
}

func TestYamuxDeadlinesResetAndGoAway(t *testing.T) {
	c1, c2 := startTCPPair(t)
	srv := Server(c2)
	defer srv.Close()
	cli := Client(c1)
	defer cli.Close()

	acceptDone := make(chan *Stream, 1)
	go func() {
		st, err := srv.AcceptStream()
		if err == nil {
			acceptDone <- st
		}
	}()

	st, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srvSt := <-acceptDone
	defer srvSt.Close()

	// Read deadline timeout.
	_ = st.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	var buf [8]byte
	if _, err := st.Read(buf[:]); !errors.Is(err, ErrTimeout) {
		t.Fatalf("expected ErrTimeout on Read, got %v", err)
	}
	_ = st.SetReadDeadline(time.Time{})

	// Server sends Ping SYN and client replies with ACK.
	if _, err := srv.Ping(2 * time.Second); err != nil {
		t.Fatalf("server->client Ping: %v", err)
	}

	// Server closes with unread data -> sends RST; client Read observes ErrStreamReset or EOF.
	_, _ = st.Write([]byte("trigger-rst"))
	time.Sleep(20 * time.Millisecond)
	_ = srvSt.Close()
	_ = st.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := st.Read(buf[:]); err == nil {
		t.Fatal("expected error after peer close")
	}

	// GoAway marks IsStreamIDFull().
	goAway := makeHeader(typeGoAway, 0, 0, goAwayNormal)
	_, _ = c2.Write(goAway[:])
	deadline := time.Now().Add(2 * time.Second)
	for !cli.IsStreamIDFull() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !cli.IsStreamIDFull() {
		t.Fatal("expected IsStreamIDFull() after remote GoAway")
	}
	if _, err := cli.OpenStream(); !errors.Is(err, ErrStreamsExhausted) {
		t.Fatalf("expected ErrStreamsExhausted after GoAway, got %v", err)
	}
}

func TestYamuxOversizedFrameAndConcurrentCloseWriteRace(t *testing.T) {
	// 1. Oversized incoming Data frame triggers protoErr shutdown instead of OOM.
	c1, c2 := startTCPPair(t)
	cli := Client(c1)
	defer cli.Close()
	bad := makeHeader(typeData, 0, 1, maxIncomingDataLen+1)
	_, _ = c2.Write(bad[:])
	deadline := time.Now().Add(2 * time.Second)
	for !cli.IsClosed() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !cli.IsClosed() {
		t.Fatal("expected session to close on oversized Data frame")
	}

	// 2. Concurrent Write + CloseWrite + Close under -race must not panic or hang.
	p1, p2 := startTCPPair(t)
	srv := Server(p2)
	defer srv.Close()
	cli2 := Client(p1)
	defer cli2.Close()
	go func() {
		for {
			st, err := srv.AcceptStream()
			if err != nil {
				return
			}
			go func(st *Stream) {
				defer st.Close()
				_, _ = io.Copy(io.Discard, st)
			}(st)
		}
	}()
	for range 10 {
		st, err := cli2.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			buf := make([]byte, 8192)
			for range 20 {
				if _, err := st.Write(buf); err != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			time.Sleep(2 * time.Millisecond)
			_ = st.CloseWrite()
			_ = st.Close()
		}()
		wg.Wait()
	}

	// 3. addSendWindow saturates cleanly at MaxUint32 without wrapping.
	w1, w2 := startTCPPair(t)
	ws := Client(w1)
	defer ws.Close()
	defer w2.Close()
	st, err := ws.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	st.addSendWindow(^uint32(0))
	st.sendMu.Lock()
	gotWin := st.sendWindow
	st.sendMu.Unlock()
	if gotWin != ^uint32(0) {
		t.Fatalf("sendWindow wrapped to %d, want MaxUint32", gotWin)
	}
}

func TestYamuxForceCloseReturnsShutdownAndWriteDeadlineUnblocksEnqueue(t *testing.T) {
	// 1. Abrupt session close must return ErrSessionShutdown, not clean io.EOF.
	c1, c2 := startTCPPair(t)
	cli := Client(c1)
	defer cli.Close()
	st, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	go func() {
		time.Sleep(15 * time.Millisecond)
		_ = c2.Close()
	}()
	var buf [8]byte
	if _, err := st.Read(buf[:]); !errors.Is(err, ErrSessionShutdown) {
		t.Fatalf("Read after abrupt session close = %v, want ErrSessionShutdown", err)
	}

	// 2. enqueueData respects SetWriteDeadline when the data queue is saturated.
	q1, q2 := net.Pipe()
	defer q1.Close()
	defer q2.Close()
	qs := Client(q1)
	defer qs.Close()
	qst, err := qs.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer qst.Close()
	// Block sendLoop on net.Pipe so dataQueue stays saturated for the full deadline.
	qs.dataMu.Lock()
	for range dataQueueSize {
		qs.dataQueue = append(qs.dataQueue, dataFrame{})
	}
	qs.dataMu.Unlock()
	_ = qst.SetWriteDeadline(time.Now().Add(30 * time.Millisecond))
	if err := qst.enqueueData(dataFrame{}); !errors.Is(err, ErrTimeout) {
		t.Fatalf("enqueueData with saturated queue = %v, want ErrTimeout", err)
	}
	qs.dataMu.Lock()
	qs.dataQueue = qs.dataQueue[:0]
	qs.dataHead = 0
	qs.dataMu.Unlock()
}

func TestStreamCloseReturnsErrStreamClosedAndSessionDiePreservesEOF(t *testing.T) {
	// 1. Local Close() must make Read() and WriteTo() return ErrStreamClosed, not io.EOF/nil.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	cli := Client(c1)
	defer cli.Close()
	st, err := cli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if _, err := st.Read(make([]byte, 8)); !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("Read after Close = %v, want ErrStreamClosed", err)
	}
	if _, err := st.WriteTo(io.Discard); !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("WriteTo after Close = %v, want ErrStreamClosed", err)
	}

	// 2. When remote EOF arrived before session.die closed, Read returns io.EOF and WriteTo returns nil.
	s1, s2 := net.Pipe()
	defer s1.Close()
	defer s2.Close()
	cli2 := Client(s1)
	st2, err := cli2.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	st2.recvMu.Lock()
	st2.recvEOF = true
	st2.recvMu.Unlock()
	_ = cli2.Close()

	if _, err := st2.Read(make([]byte, 8)); !errors.Is(err, io.EOF) {
		t.Fatalf("Read with recvEOF + session.die = %v, want io.EOF", err)
	}
	if _, err := st2.WriteTo(io.Discard); err != nil {
		t.Fatalf("WriteTo with recvEOF + session.die = %v, want nil", err)
	}
}
