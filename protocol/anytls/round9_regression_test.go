package anytls

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestSessionConnHeartbeatReplyIgnoresExpiredWriteDeadline(t *testing.T) {
	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()

	// Simulate an expired lingering write deadline left behind by an earlier Probe().
	_ = clientRaw.SetWriteDeadline(time.Now().Add(-time.Second))

	s := newSession(clientRaw, 1)
	s.sendPadding = false
	sc := &sessionConn{session: s, id: 1}

	serverDone := make(chan error, 1)
	go func() {
		// Server sends cmdHeartRequest, expects cmdHeartResponse, then sends cmdPSH("ok").
		var req [7]byte
		req[0] = cmdHeartRequest
		binary.BigEndian.PutUint32(req[1:5], 1)
		if _, err := serverRaw.Write(req[:]); err != nil {
			serverDone <- err
			return
		}
		var resp [7]byte
		if _, err := serverRaw.Read(resp[:]); err != nil {
			serverDone <- err
			return
		}
		if resp[0] != cmdHeartResponse {
			serverDone <- net.ErrClosed
			return
		}
		var psh [9]byte
		psh[0] = cmdPSH
		binary.BigEndian.PutUint32(psh[1:5], 1)
		binary.BigEndian.PutUint16(psh[5:7], 2)
		psh[7], psh[8] = 'o', 'k'
		_, err := serverRaw.Write(psh[:])
		serverDone <- err
	}()

	buf := make([]byte, 8)
	n, err := sc.Read(buf)
	if err != nil {
		t.Fatalf("sessionConn.Read failed on heartbeat with expired write deadline: %v", err)
	}
	if string(buf[:n]) != "ok" {
		t.Fatalf("got %q, want %q", string(buf[:n]), "ok")
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("server: %v", err)
	}
}
