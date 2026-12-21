package encryption

import (
	"bytes"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// TestClientRejectsTamperedServerPfsPublicKey verifies that ClientInstance.Handshake
// checks the error from nfsAEAD.Open on the server's encryptedPfsPublicKey
// instead of ignoring authentication failure and proceeding into decapsulation.
func TestClientRejectsTamperedServerPfsPublicKey(t *testing.T) {
	clientStr, serverStr := genTestKeys(t, "native", "0")
	cliInst, err := NewClient(clientStr)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	srvInst, err := NewServer(serverStr)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srvInst.Close()

	// Wire client <-> mitm <-> server so we can flip a bit in the AEAD tag of
	// the server's encryptedPfsPublicKey (first 1088+32+16 bytes from server).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvConnCh := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			srvConnCh <- c
		}
	}()
	mitmToSrv, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer mitmToSrv.Close()
	srvConn := <-srvConnCh
	defer srvConn.Close()

	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()

	mitmFromCliCh := make(chan net.Conn, 1)
	go func() {
		c, err := ln2.Accept()
		if err == nil {
			mitmFromCliCh <- c
		}
	}()
	cliConn, err := net.Dial("tcp", ln2.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cliConn.Close()
	mitmFromCli := <-mitmFromCliCh
	defer mitmFromCli.Close()

	// Forward client -> server unmodified.
	go func() { _, _ = io.Copy(mitmToSrv, mitmFromCli) }()

	// Forward server -> client, corrupting the last byte (in the 16-byte AEAD
	// tag) of encryptedPfsPublicKey so ciphertext bytes stay intact while AEAD
	// authentication MUST fail.
	go func() {
		const pfsLen = 1088 + 32 + 16
		buf := make([]byte, pfsLen)
		if _, err := io.ReadFull(mitmToSrv, buf); err != nil {
			return
		}
		buf[pfsLen-1] ^= 0x01
		_, _ = mitmFromCli.Write(buf)
		_, _ = io.Copy(mitmFromCli, mitmToSrv)
	}()

	go func() {
		_, _ = srvInst.Handshake(srvConn, nil)
	}()

	_ = cliConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := cliInst.Handshake(cliConn); err == nil {
		t.Fatal("client accepted tampered encryptedPfsPublicKey with invalid AEAD tag")
	}
}

type countingWriteConn struct {
	net.Conn
	writes atomic.Int32
}

func (c *countingWriteConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(p)
}

func TestCommonConnWriteCoalescingAndSmallReadRoundTrip(t *testing.T) {
	for _, mode := range []string{"native", "random"} {
		t.Run(mode, func(t *testing.T) {
			clientStr, serverStr := genTestKeys(t, mode, "30")
			client, err := NewClient(clientStr)
			if err != nil {
				t.Fatal(err)
			}
			server, err := NewServer(serverStr)
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()

			// 1-RTT handshake + coalesced 48 KiB write (6 records -> 1 underlying Write).
			c, serverC, serverEr := handshakePair(t, client, server)
			s := fetchServer(t, serverC, serverEr)
			defer c.Close()
			defer s.Close()

			cw := &countingWriteConn{Conn: c.Conn}
			c.Conn = cw

			payload := make([]byte, 48<<10)
			for i := range payload {
				payload[i] = byte(i*13 + 5)
			}
			if _, err := c.Write(payload); err != nil {
				t.Fatalf("Write: %v", err)
			}
			if got := cw.writes.Load(); got != 1 {
				t.Fatalf("underlying Write count for 48 KiB = %d, want 1", got)
			}

			// Read back with a small 512B buffer (exercises pooled leftBuf slow path)
			// followed by a large 32 KiB buffer (exercises in-place fast path).
			got := make([]byte, 0, len(payload))
			smallBuf := make([]byte, 512)
			for len(got) < 16<<10 {
				n, err := s.Read(smallBuf)
				if err != nil {
					t.Fatalf("small Read: %v", err)
				}
				got = append(got, smallBuf[:n]...)
			}
			bigBuf := make([]byte, 32<<10)
			for len(got) < len(payload) {
				n, err := s.Read(bigBuf)
				if err != nil {
					t.Fatalf("big Read: %v", err)
				}
				got = append(got, bigBuf[:n]...)
			}
			if !bytes.Equal(got, payload) {
				t.Fatal("1-RTT payload mismatch")
			}

			// 0-RTT handshake (especially important for random/XorMode==2 so
			// serverRandom is read before AdaptiveReader initializes!).
			c2, serverC2, serverEr2 := handshakePair(t, client, server)
			defer c2.Close()
			p2 := bytes.Repeat([]byte("0RTT-CHECK"), 3000)
			go writeAll(t, c2, p2)
			s2 := fetchServer(t, serverC2, serverEr2)
			defer s2.Close()
			readAndVerify(t, s2, p2)

			p3 := bytes.Repeat([]byte("SERVER-TO-CLIENT"), 2000)
			go writeAll(t, s2, p3)
			readAndVerify(t, c2, p3)
		})
	}
}
