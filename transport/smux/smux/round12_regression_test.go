package smux

import (
	"errors"
	"math"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/common"
)

func TestDeadlineUnixEpochImmediatelyTimesOut(t *testing.T) {
	if got := common.DeadlineUnixNano(time.Unix(0, 0)); got == 0 {
		t.Fatal("DeadlineUnixNano(Unix(0,0)) = 0, want non-zero")
	}
	if got := common.DeadlineUnixNano(time.Unix(-5, 0)); got == 0 {
		t.Fatal("DeadlineUnixNano(pre-epoch) = 0, want non-zero")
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

func TestDeadlineUnixNanoOutOfRangeClamping(t *testing.T) {
	farFuture := time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := common.DeadlineUnixNano(farFuture); got != math.MaxInt64 {
		t.Fatalf("DeadlineUnixNano(9999) = %d, want math.MaxInt64", got)
	}
	pre1678 := time.Date(1600, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := common.DeadlineUnixNano(pre1678); got != 1 {
		t.Fatalf("DeadlineUnixNano(1600) = %d, want 1", got)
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

	if err := st.SetReadDeadline(pre1678); err != nil {
		t.Fatalf("SetReadDeadline(pre1678): %v", err)
	}
	var buf [8]byte
	if _, err := st.Read(buf[:]); !errors.Is(err, ErrTimeout) {
		t.Fatalf("Read with pre-1678 deadline = %v, want ErrTimeout", err)
	}

	// Far-future deadline must not wrap negative and immediately time out.
	if err := st.SetWriteDeadline(farFuture); err != nil {
		t.Fatalf("SetWriteDeadline(farFuture): %v", err)
	}
	if _, err := st.Write([]byte("ok")); err != nil {
		t.Fatalf("Write with far-future deadline failed: %v", err)
	}
}
