package server

import (
	"bytes"
	"io"
	"testing"
)

type spyReaderWriterTo struct {
	*bytes.Reader
	writeToCalled bool
}

func (s *spyReaderWriterTo) WriteTo(w io.Writer) (int64, error) {
	s.writeToCalled = true
	return s.Reader.WriteTo(w)
}

type spyWriterReaderFrom struct {
	bytes.Buffer
	readFromCalled bool
}

func (s *spyWriterReaderFrom) ReadFrom(r io.Reader) (int64, error) {
	s.readFromCalled = true
	return s.Buffer.ReadFrom(r)
}

func TestCopyPooledBypassesReaderFromAndWriterTo(t *testing.T) {
	payload := bytes.Repeat([]byte("masque-pooled-relay"), 2048)
	src := &spyReaderWriterTo{Reader: bytes.NewReader(payload)}
	dst := &spyWriterReaderFrom{}

	n, err := copyPooled(dst, src)
	if err != nil {
		t.Fatalf("copyPooled: %v", err)
	}
	if n != int64(len(payload)) {
		t.Fatalf("copied = %d, want %d", n, len(payload))
	}
	if !bytes.Equal(dst.Bytes(), payload) {
		t.Fatal("copied payload mismatch")
	}
	if src.writeToCalled {
		t.Fatal("copyPooled invoked src.WriteTo instead of using the pooled buffer")
	}
	if dst.readFromCalled {
		t.Fatal("copyPooled invoked dst.ReadFrom instead of using the pooled buffer")
	}
}
