package smux

import (
	"errors"
	"net"
	"testing"
	"time"
)

func TestDeadlineUnixEpochImmediatelyTimesOut(t *testing.T) {
	if got := deadlineUnixNano(time.Unix(0, 0)); got == 0 {
		t.Fatal("deadlineUnixNano(Unix(0,0)) = 0, want non-zero")
	}
	if got := deadlineUnixNano(time.Unix(-5, 0)); got == 0 {
		t.Fatal("deadlineUnixNano(pre-epoch) = 0, want non-zero")
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	srv, err := Server(c2, nil)
	if err != nil {
		t.Fatalf("Server: %v", err)
	}
	defer srv.Close()
	cli, err := Client(c1, nil)
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	defer cli.Close()

	st, err := cli.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()

	for _, dl := range []time.Time{time.Unix(0, 0), time.Unix(-10, 0)} {
		if err := st.SetReadDeadline(dl); err != nil {
			t.Fatalf("SetReadDeadline(%v): %v", dl, err)
		}
		var buf [8]byte
		_, err := st.Read(buf[:])
		if !errors.Is(err, ErrTimeout) {
			t.Fatalf("Read with deadline %v: err = %v, want ErrTimeout", dl, err)
		}
	}
}
