package netproxy

import (
	"bufio"
	"io"
	"net"
	"syscall"

	"github.com/daeuniverse/outbound/pool"
)

type onlyWriter struct{ io.Writer }

// CopyPooledOrSplice copies from src to w using downstream io.WriterTo or
// kernel splice(2) (*net.TCPConn / *net.UnixConn) when available, and
// otherwise copies with a pooled 32 KiB buffer without triggering Go's
// unpooled 32 KiB fallback in io.Copy / (*net.TCPConn).ReadFrom.
func CopyPooledOrSplice(w io.Writer, src io.Reader) (int64, error) {
	if wt, ok := src.(io.WriterTo); ok {
		return wt.WriteTo(w)
	}
	if _, ok := src.(syscall.Conn); ok {
		if rf, ok := w.(io.ReaderFrom); ok {
			return rf.ReadFrom(src)
		}
	}
	buf := pool.GetBuffer(32 << 10)
	defer pool.PutBuffer(buf)
	return io.CopyBuffer(onlyWriter{w}, src, buf)
}

// BufferedConn serves Read from a bufio.Reader that already consumed part of
// the stream -- a protocol handshake -- so the bytes that reader pulled past
// the handshake are not lost when the session switches to the connection. Once
// the buffered bytes are drained, the bufio.Reader is released (set to nil) so
// its 4-32 KiB buffer is not pinned for the lifetime of the connection and
// subsequent Reads/WriteTo go straight to the underlying Conn.
type BufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *BufferedConn) Read(p []byte) (int, error) {
	if c.r != nil {
		if c.r.Buffered() == 0 {
			c.r = nil
			return c.Conn.Read(p)
		}
		n, err := c.r.Read(p)
		if c.r.Buffered() == 0 {
			c.r = nil
		}
		return n, err
	}
	return c.Conn.Read(p)
}

// WriteTo drains any remaining buffered bytes from c.r, releases c.r, and then
// delegates to c.Conn so io.Copy can use splice(2) / ReaderFrom / WriterTo.
func (c *BufferedConn) WriteTo(w io.Writer) (int64, error) {
	var total int64
	if c.r != nil {
		if buffered := c.r.Buffered(); buffered > 0 {
			data, err := c.r.Peek(buffered)
			if len(data) > 0 {
				wn, werr := w.Write(data)
				_, _ = c.r.Discard(wn)
				total += int64(wn)
				if werr != nil {
					return total, werr
				}
				if wn != len(data) {
					return total, io.ErrShortWrite
				}
			}
			if err != nil {
				return total, err
			}
		}
		c.r = nil
	}
	n, err := CopyPooledOrSplice(w, c.Conn)
	return total + n, err
}

// ReadFrom delegates directly to c.Conn so upload splice(2) is preserved.
func (c *BufferedConn) ReadFrom(src io.Reader) (int64, error) {
	return CopyPooledOrSplice(c.Conn, src)
}

// bufferedCloseWriteConn composes BufferedConn with CloseWriter so callers
// retain both CloseWrite half-close support and (*BufferedConn).WriteTo (and
// thus Linux splice(2) for *net.TCPConn) in a single heap allocation.
type bufferedCloseWriteConn struct {
	BufferedConn
	CloseWriter
}

// NewBufferedConn returns conn reading through r.
//
// A conn that supports a half-close keeps that capability: the wrapper composes
// bufferedCloseWriteConn rather than defining CloseWrite on BufferedConn itself.
// A wrapper that answers CloseWrite for an inner conn that cannot half-close
// would make the relay believe the peer received its FIN, so the capability must
// stay fail-closed.
func NewBufferedConn(conn net.Conn, r *bufio.Reader) net.Conn {
	if cw, ok := conn.(CloseWriter); ok {
		return &bufferedCloseWriteConn{
			BufferedConn: BufferedConn{Conn: conn, r: r},
			CloseWriter:  cw,
		}
	}
	return &BufferedConn{Conn: conn, r: r}
}
