package anytls

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/pool"
)

func TestPacketStreamOver512TinyChunksDoesNotDeadlock(t *testing.T) {
	s := newStream(nil, 1)
	ps := &packetStream{
		stream: s,
		addr:   netip.MustParseAddrPort("1.1.1.1:53"),
	}

	const payloadLen = 1000
	frame := make([]byte, 2+payloadLen)
	binary.BigEndian.PutUint16(frame[:2], payloadLen)
	for i := range payloadLen {
		frame[2+i] = byte(i)
	}

	pushDone := make(chan struct{})
	go func() {
		defer close(pushDone)
		// Deliver 1002 1-byte chunks (> maxChunkRingSize=512).
		for _, b := range frame {
			chunk := pool.GetBuffer(1)
			chunk[0] = b
			s.pushData(chunk)
		}
	}()

	select {
	case <-pushDone:
	case <-time.After(2 * time.Second):
		t.Fatal("pushData deadlocked on >512 1-byte chunks")
	}

	out := make([]byte, payloadLen)
	n, ap, err := ps.ReadFromAddrPort(out)
	if err != nil {
		t.Fatalf("ReadFromAddrPort failed: %v", err)
	}
	if n != payloadLen || ap != ps.addr || !bytes.Equal(out, frame[2:]) {
		t.Fatalf("unexpected payload/addr: n=%d ap=%v", n, ap)
	}
}

func TestSessionRunSYNACKErrorDoesNotBlockOnStreamWriteMu(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	sess := newSession(c1, 1)
	st := newStream(sess, 1)
	sess.streamLock.Lock()
	sess.streams = make(map[uint32]*stream)
	sess.streams[1] = st
	sess.streamLock.Unlock()

	// Hold st.writeMu to simulate a blocked stream.Write on the same stream.
	st.writeMu.Lock()
	defer st.writeMu.Unlock()

	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		sess.run()
	}()

	// Write cmdSYNACK with error message, then close peer so run() exits cleanly.
	errMsg := []byte("refused")
	hdr := make([]byte, 7+len(errMsg))
	hdr[0] = cmdSYNACK
	binary.BigEndian.PutUint32(hdr[1:5], 1)
	binary.BigEndian.PutUint16(hdr[5:7], uint16(len(errMsg)))
	copy(hdr[7:], errMsg)
	if _, err := c2.Write(hdr); err != nil {
		t.Fatalf("write cmdSYNACK: %v", err)
	}
	_ = c2.Close()

	select {
	case <-runDone:
	case <-time.After(time.Second):
		t.Fatal("session.run() blocked on stream.writeMu during cmdSYNACK error handling")
	}
	if !st.closed.Load() {
		t.Fatal("expected refused stream to be marked closed")
	}
}
