package netproxy

import (
	"bufio"
	"io"
	"net"
)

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
	n, err := io.Copy(w, c.Conn)
	return total + n, err
}

// bufferedCloseWriteConn composes *BufferedConn with CloseWriter so callers
// retain both CloseWrite half-close support and (*BufferedConn).WriteTo (and
// thus Linux splice(2) for *net.TCPConn).
type bufferedCloseWriteConn struct {
	*BufferedConn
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
	bc := &BufferedConn{Conn: conn, r: r}
	if cw, ok := conn.(CloseWriter); ok {
		return &bufferedCloseWriteConn{BufferedConn: bc, CloseWriter: cw}
	}
	return bc
}
