package shadowtls

import (
	"crypto/hmac"
	"crypto/sha1"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
)

// serialCheckConn panics/fails if two Write calls ever overlap concurrently.
type serialCheckConn struct {
	net.Conn
	inWrite atomic.Int32
	overlap atomic.Bool
}

func (c *serialCheckConn) Write(p []byte) (int, error) {
	if c.inWrite.Add(1) > 1 {
		c.overlap.Store(true)
	}
	defer c.inWrite.Add(-1)
	return c.Conn.Write(p)
}

func TestVerifiedConnReadSendAlertSerializedWithWrite(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Drain writes on peer so writes never block.
	go func() { _, _ = io.Copy(io.Discard, c2) }()

	sc := &serialCheckConn{Conn: c1}
	vc := newVerifiedConn(
		sc,
		hmac.New(sha1.New, []byte("pass")),
		hmac.New(sha1.New, []byte("pass")),
		nil,
	)

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_, _ = vc.Write([]byte("hello-shadowtls-payload"))
		}
	}()
	go func() {
		defer wg.Done()
		// Feed malformed records to trigger Read -> sendAlert concurrently with Write.
		for i := 0; i < 20; i++ {
			_, _ = c2.Write([]byte{handshake, 3, 3, 0, 0})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			_, _ = vc.Read(make([]byte, 16))
		}
	}()
	wg.Wait()

	if sc.overlap.Load() {
		t.Fatal("Read's sendAlert overlapped concurrently with Write on underlying Conn")
	}
}
