package smux

import (
	"bytes"
	"io"
	"net"
	"testing"
)

func TestStreamWriteToReturnsNilOnNormalEOF(t *testing.T) {
	for _, ver := range []int{1, 2} {
		cfg := *DefaultConfig
		cfg.Version = ver
		cfg.KeepAliveDisabled = true

		c1, c2 := net.Pipe()
		cli, err := Client(c1, &cfg)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := Server(c2, &cfg)
		if err != nil {
			t.Fatal(err)
		}

		payload := []byte("hello-writeto-eof-contract")
		go func() {
			st, err := srv.AcceptStream()
			if err != nil {
				return
			}
			_, _ = st.Write(payload)
			_ = st.Close()
		}()

		st, err := cli.OpenStream()
		if err != nil {
			t.Fatalf("v%d OpenStream: %v", ver, err)
		}
		var dst bytes.Buffer
		n, err := st.WriteTo(&dst)
		if err != nil {
			t.Fatalf("v%d WriteTo returned %v on normal EOF, want nil (io.WriterTo contract)", ver, err)
		}
		if n != int64(len(payload)) || !bytes.Equal(dst.Bytes(), payload) {
			t.Fatalf("v%d WriteTo copied (%d, %q), want (%d, %q)", ver, n, dst.Bytes(), len(payload), payload)
		}
		_ = st.Close()
		_ = cli.Close()
		_ = srv.Close()
	}
}

func TestOpenStreamRegistersBeforeSendingSYN(t *testing.T) {
	cfg := *DefaultConfig
	cfg.KeepAliveDisabled = true
	c1, c2 := net.Pipe()
	cli, err := Client(c1, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv, err := Server(c2, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Server immediately writes and closes the stream as soon as AcceptStream returns.
	want := []byte("immediate-banner")
	go func() {
		st, err := srv.AcceptStream()
		if err != nil {
			return
		}
		_, _ = st.Write(want)
		_ = st.Close()
	}()

	st, err := cli.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}
