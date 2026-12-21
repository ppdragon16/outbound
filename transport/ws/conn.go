package ws

import (
	"io"
	"time"

	"github.com/daeuniverse/outbound/pkg/oops"
	"github.com/gorilla/websocket"
)

type conn struct {
	*websocket.Conn
	reader io.Reader
}

func newConn(wsc *websocket.Conn) *conn {
	return &conn{
		Conn: wsc,
	}
}

func (c *conn) Read(b []byte) (n int, err error) {
	for {
		if c.reader == nil {
			_, r, err := c.Conn.NextReader()
			if err != nil {
				return 0, err
			}
			c.reader = r
		}
		n, err = c.reader.Read(b)
		if err == io.EOF {
			c.reader = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (c *conn) Write(b []byte) (n int, err error) {
	if err = c.Conn.WriteMessage(websocket.BinaryMessage, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *conn) SetDeadline(t time.Time) error {
	return oops.Join(c.Conn.SetReadDeadline(t), c.Conn.SetWriteDeadline(t))
}
