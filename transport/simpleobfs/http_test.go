package simpleobfs

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
)

// fragmentedConn serves the writes it received as reads, splitting the first
// response into arbitrarily fragmented chunks, as TCP segments do in practice.
type fragmentedConn struct {
	net.Conn
	chunks []chunk
	i      int
}

type chunk struct {
	b   []byte
	sep bool // insert an EOF error after this chunk
}

func (c *fragmentedConn) Read(p []byte) (int, error) {
	if c.i >= len(c.chunks) {
		return 0, io.EOF
	}
	ch := c.chunks[c.i]
	c.i++
	n := copy(p, ch.b)
	return n, nil
}

func (c *fragmentedConn) Write(p []byte) (int, error) { return len(p), nil }

// TestReadFirstResponseStraddlesSegments verifies a "\r\n\r\n"-terminated
// header split across multiple reads is accumulated instead of aborting the
// stream, and that body bytes riding behind the terminator in the same read
// are delivered (the fast-relay case that once tripped the size bound).
func TestReadFirstResponseStraddlesSegments(t *testing.T) {
	header1 := "HTTP/1.1 200 OK\r\nContent-"
	header2 := "Length: 0\r\n\r\n"
	body := bytes.Repeat([]byte("x"), 4096) // full header + body in one read

	c := &fragmentedConn{chunks: []chunk{
		{b: []byte(header1)},
		{b: append([]byte(header2), body...)},
	}}
	ho := NewHTTPObfs(c, "h", "80", "/").(*HTTPObfs)

	out := make([]byte, len(body))
	total := 0
	for total < len(out) {
		n, err := ho.Read(out[total:])
		if err != nil {
			t.Fatalf("Read at %d: %v", total, err)
		}
		total += n
	}
	if !bytes.Equal(out, body) {
		t.Fatalf("body mismatch: got %d bytes, prefix %q", total, out[:32])
	}
}

// TestReadFirstResponseRejectsOversizedHeader verifies the accumulation is
// still bounded once no terminator shows up.
func TestReadFirstResponseRejectsOversizedHeader(t *testing.T) {
	oversized := bytes.Repeat([]byte("a"), maxResponseHeaderSize+1)
	c := &fragmentedConn{chunks: []chunk{
		{b: oversized[:maxResponseHeaderSize]},
		{b: oversized[maxResponseHeaderSize:]},
	}}
	ho := NewHTTPObfs(c, "h", "80", "/").(*HTTPObfs)
	buf := make([]byte, 1<<15)
	if _, err := ho.Read(buf); err == nil {
		t.Fatal("expected oversized-header error")
	}
}

type readResult struct {
	b   []byte
	err error
}

type scriptedConn struct {
	net.Conn
	reads []readResult
	i     int
}

func (c *scriptedConn) Read(p []byte) (int, error) {
	if c.i >= len(c.reads) {
		return 0, io.EOF
	}
	r := c.reads[c.i]
	c.i++
	n := copy(p, r.b)
	return n, r.err
}

func (c *scriptedConn) Write(p []byte) (int, error) { return len(p), nil }

type partialWriter struct {
	limit int
	err   error
	buf   bytes.Buffer
}

func (w *partialWriter) Write(p []byte) (int, error) {
	n := len(p)
	if n > w.limit {
		n = w.limit
	}
	w.buf.Write(p[:n])
	return n, w.err
}

func TestWriteToHandlesEOFWithDataAndPreservesShortWrite(t *testing.T) {
	t.Run("data_and_eof_same_read", func(t *testing.T) {
		c := &scriptedConn{reads: []readResult{
			{b: []byte("HTTP/1.1 200 OK\r\n\r\nhello world"), err: io.EOF},
		}}
		ho := NewHTTPObfs(c, "h", "80", "/").(*HTTPObfs)
		var dst bytes.Buffer
		n, err := ho.WriteTo(&dst)
		if err != nil {
			t.Fatalf("WriteTo err = %v, want nil", err)
		}
		if n != int64(len("hello world")) || dst.String() != "hello world" {
			t.Fatalf("WriteTo = (%d, %q), want (%d, %q)", n, dst.String(), len("hello world"), "hello world")
		}
	})

	t.Run("clean_eof_before_header", func(t *testing.T) {
		c := &scriptedConn{reads: []readResult{{err: io.EOF}}}
		ho := NewHTTPObfs(c, "h", "80", "/").(*HTTPObfs)
		var dst bytes.Buffer
		n, err := ho.WriteTo(&dst)
		if err != nil || n != 0 {
			t.Fatalf("WriteTo clean EOF = (%d, %v), want (0, nil)", n, err)
		}
	})

	t.Run("truncated_header_returns_unexpected_eof", func(t *testing.T) {
		c := &scriptedConn{reads: []readResult{
			{b: []byte("HTTP/1.1 200 OK\r\nX-Partial: 1"), err: io.EOF},
		}}
		ho := NewHTTPObfs(c, "h", "80", "/").(*HTTPObfs)
		var dst bytes.Buffer
		if _, err := ho.WriteTo(&dst); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("WriteTo truncated header err = %v, want io.ErrUnexpectedEOF", err)
		}
	})

	t.Run("short_write_preserves_unwritten_body", func(t *testing.T) {
		c := &scriptedConn{reads: []readResult{
			{b: []byte("HTTP/1.1 200 OK\r\n\r\nhello world")},
			{b: []byte("!")},
		}}
		ho := NewHTTPObfs(c, "h", "80", "/").(*HTTPObfs)

		pw := &partialWriter{limit: 5}
		n, err := ho.WriteTo(pw)
		if !errors.Is(err, io.ErrShortWrite) || n != 5 || pw.buf.String() != "hello" {
			t.Fatalf("first WriteTo = (%d, %q, %v), want (5, \"hello\", io.ErrShortWrite)", n, pw.buf.String(), err)
		}

		// Remaining buffered prefix + trailing stream bytes must all be delivered.
		var rest bytes.Buffer
		n2, err := ho.WriteTo(&rest)
		if err != nil {
			t.Fatalf("second WriteTo err = %v", err)
		}
		if n2 != int64(len(" world!")) || rest.String() != " world!" {
			t.Fatalf("second WriteTo = (%d, %q), want (%d, \" world!\")", n2, rest.String(), len(" world!"))
		}
	})

	t.Run("write_error_preserves_unwritten_body", func(t *testing.T) {
		writeErr := errors.New("temporary write error")
		c := &scriptedConn{reads: []readResult{
			{b: []byte("HTTP/1.1 200 OK\r\n\r\nabcdef")},
		}}
		ho := NewHTTPObfs(c, "h", "80", "/").(*HTTPObfs)

		pw := &partialWriter{limit: 2, err: writeErr}
		n, err := ho.WriteTo(pw)
		if !errors.Is(err, writeErr) || n != 2 || pw.buf.String() != "ab" {
			t.Fatalf("first WriteTo = (%d, %q, %v), want (2, \"ab\", %v)", n, pw.buf.String(), err, writeErr)
		}

		var rest bytes.Buffer
		if _, err := ho.WriteTo(&rest); err != nil {
			t.Fatalf("second WriteTo err = %v", err)
		}
		if rest.String() != "cdef" {
			t.Fatalf("remaining body = %q, want \"cdef\"", rest.String())
		}
	})
}
