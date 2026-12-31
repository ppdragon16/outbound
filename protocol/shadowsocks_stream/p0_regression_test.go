package shadowsocks_stream

import (
	"bytes"
	"io"
	"net"
	"testing"

	"github.com/daeuniverse/outbound/ciphers"
)

func TestTcpConnWriteDoesNotMutateCallerSlice(t *testing.T) {
	for _, method := range []string{"aes-128-cfb", "chacha20"} {
		t.Run(method, func(t *testing.T) {
			encCipher, err := ciphers.NewStreamCipher(method, "secret-password")
			if err != nil {
				t.Fatal(err)
			}
			decCipher := encCipher.Clone()

			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()

			writerConn := NewTcpConn(c1, encCipher)
			readerConn := NewTcpConn(c2, decCipher)

			writes := [][]byte{
				[]byte("first-write-payload"),
				[]byte("second-write-must-not-be-mutated-in-place"),
				[]byte("third-unaligned-write-1234567890"),
			}

			var want bytes.Buffer
			readDone := make(chan []byte, 1)
			readErr := make(chan error, 1)
			for _, w := range writes {
				want.Write(w)
			}
			go func() {
				out := make([]byte, want.Len())
				_, err := io.ReadFull(readerConn, out)
				if err != nil {
					readErr <- err
					return
				}
				readDone <- out
			}()

			for i, w := range writes {
				orig := append([]byte(nil), w...)
				n, err := writerConn.Write(w)
				if err != nil {
					t.Fatalf("write %d: %v", i, err)
				}
				if n != len(orig) {
					t.Fatalf("write %d: n=%d, want %d", i, n, len(orig))
				}
				if !bytes.Equal(w, orig) {
					t.Fatalf("write %d mutated caller slice in-place: got %x, want %x", i, w, orig)
				}
			}

			select {
			case err := <-readErr:
				t.Fatalf("peer ReadFull: %v", err)
			case got := <-readDone:
				if !bytes.Equal(got, want.Bytes()) {
					t.Fatalf("decrypted stream = %q, want %q", got, want.String())
				}
			}
		})
	}
}
