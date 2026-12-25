package smux

import (
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type r14BlockingWriteConn struct {
	net.Conn
	blockWrites atomic.Bool
	unblock     chan struct{}
}

func (c *r14BlockingWriteConn) Write(p []byte) (int, error) {
	if c.blockWrites.Load() {
		<-c.unblock
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

func TestStreamCloseNoDuplicateFINAndImmediateTokenRecycle(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	cfg := *DefaultConfig
	cfg.KeepAliveDisabled = true
	client, err := Client(c1, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	finCount := atomic.Int32{}
	doneRead := make(chan struct{})
	go func() {
		defer close(doneRead)
		var hdr rawHeader
		for {
			if _, err := io.ReadFull(c2, hdr[:]); err != nil {
				return
			}
			if hdr.Length() > 0 {
				if _, err := io.CopyN(io.Discard, c2, int64(hdr.Length())); err != nil {
					return
				}
			}
			if hdr.Cmd() == cmdFIN {
				finCount.Add(1)
			}
		}
	}()

	st, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close after CloseWrite: %v", err)
	}
	_ = client.Close()
	<-doneRead
	if got := finCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 cmdFIN after CloseWrite+Close, got %d", got)
	}

	// Verify Close recycles buffered receive tokens even when cmdFIN blocks.
	c3, c4 := net.Pipe()
	defer c3.Close()
	defer c4.Close()
	bc := &r14BlockingWriteConn{Conn: c3, unblock: make(chan struct{})}
	defer close(bc.unblock)

	cfg2 := *DefaultConfig
	cfg2.KeepAliveDisabled = true
	cfg2.MaxReceiveBuffer = 1024
	cfg2.MaxStreamBuffer = 1024
	client2, err := Client(bc, &cfg2)
	if err != nil {
		t.Fatal(err)
	}
	defer client2.Close()

	// Drain initial SYN from client2, then push 512 bytes to that stream ID.
	go func() {
		var hdr rawHeader
		if _, err := io.ReadFull(c4, hdr[:]); err != nil {
			return
		}
		frame := make([]byte, headerSize+512)
		frame[0] = byte(cfg2.Version)
		frame[1] = cmdPSH
		binary.LittleEndian.PutUint16(frame[2:4], 512)
		binary.LittleEndian.PutUint32(frame[4:8], hdr.StreamID())
		_, _ = c4.Write(frame)
	}()

	st2, err := client2.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for atomic.LoadInt32(&client2.bucket) == int32(cfg2.MaxReceiveBuffer) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if atomic.LoadInt32(&client2.bucket) >= int32(cfg2.MaxReceiveBuffer) {
		t.Fatal("expected bucket to decrease after receiving PSH")
	}

	// Block all writes (simulating stalled socket during cmdFIN).
	bc.blockWrites.Store(true)
	go func() {
		_ = st2.Close()
	}()

	deadline = time.Now().Add(500 * time.Millisecond)
	for atomic.LoadInt32(&client2.bucket) < int32(cfg2.MaxReceiveBuffer) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := atomic.LoadInt32(&client2.bucket); got != int32(cfg2.MaxReceiveBuffer) {
		t.Fatalf("bucket = %d, want %d recycled immediately on Close", got, cfg2.MaxReceiveBuffer)
	}
}
