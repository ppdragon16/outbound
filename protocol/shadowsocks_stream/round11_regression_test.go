package shadowsocks_stream

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/daeuniverse/outbound/ciphers"
)

func TestTcpConnConcurrentReadWriteDistinctIVs(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	clientCipher, err := ciphers.NewStreamCipher("aes-128-cfb", "shared-secret")
	if err != nil {
		t.Fatal(err)
	}
	serverCipher, err := ciphers.NewStreamCipher("aes-128-cfb", "shared-secret")
	if err != nil {
		t.Fatal(err)
	}

	client := NewTcpConn(c1, clientCipher)
	server := NewTcpConn(c2, serverCipher)

	// Server writes first so client receives server's IV BEFORE client's first Write.
	// Client's Write must generate its own fresh encryption IV (never reusing server's IV).
	var wg sync.WaitGroup
	errCh := make(chan error, 4)

	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, err := server.Write([]byte("from-server")); err != nil {
			errCh <- err
			return
		}
		buf := make([]byte, 64)
		n, err := io.ReadFull(server, buf[:len("from-client")])
		if err != nil || string(buf[:n]) != "from-client" {
			errCh <- io.ErrUnexpectedEOF
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 64)
		n, err := io.ReadFull(client, buf[:len("from-server")])
		if err != nil || string(buf[:n]) != "from-server" {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		if _, err := client.Write([]byte("from-client")); err != nil {
			errCh <- err
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent stream error: %v", err)
		}
	}

	if bytes.Equal(clientCipher.EncIV(), serverCipher.EncIV()) {
		t.Fatalf("two-time pad: client reused server's IV (%x)", clientCipher.EncIV())
	}
}
