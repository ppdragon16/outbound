package encryption

import (
	"io"
	"net"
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
