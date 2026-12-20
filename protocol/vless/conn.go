// protocol spec:
// https://trojan-gfw.github.io/trojan/protocol

package vless

import (
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/vmess"
	"google.golang.org/protobuf/proto"
)

var (
	FailAuthErr = fmt.Errorf("incorrect UUID")
)

type Metadata struct {
	vmess.Metadata
	Flow string
	Mux  bool
}

type Conn struct {
	net.Conn
	metadata            Metadata
	cmdKey              []byte
	cachedProxyAddrIpIP netip.AddrPort

	writeMutex  sync.Mutex
	readMutex   sync.Mutex
	onceWrite   bool
	onceRead    sync.Once
	readInitErr error
	flushTimer  *time.Timer
	closed      bool

	addonsBytes []byte
	readWrapper netproxy.ReadWrapper
}

// Unwrap returns the underlying net.Conn, allowing transport layers
// (e.g. mux keepalive) to traverse down to the raw TCP connection.
func (c *Conn) Unwrap() net.Conn {
	return c.Conn
}

// CloseWrite forwards the half-close to the inner conn so a relay FIN
// propagates through the tunnel as a transport FIN.
func (c *Conn) CloseWrite() error {
	if cw, ok := c.Conn.(netproxy.CloseWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

// Close stops any pending initial-flush timer and closes the underlying conn.
func (c *Conn) Close() error {
	c.writeMutex.Lock()
	c.closed = true
	if c.flushTimer != nil {
		c.flushTimer.Stop()
		c.flushTimer = nil
	}
	c.writeMutex.Unlock()
	return c.Conn.Close()
}

func NewConn(conn net.Conn, metadata Metadata, cmdKey []byte) (c *Conn, err error) {

	// DO NOT use pool here because Close() cannot interrupt the reading or writing, which will modify the value of the pool buffer.
	key := make([]byte, len(cmdKey))
	copy(key, cmdKey)
	c = &Conn{
		Conn:     conn,
		metadata: metadata,
		cmdKey:   key,
	}
	c.readWrapper = netproxy.ReadWrapper{ReadFunc: c.read}
	if metadata.Network == "udp" && metadata.Flow != XRV {
		proxyAddrIp, err := common.ResolveUDPAddr(net.JoinHostPort(c.metadata.Hostname, strconv.Itoa(int(c.metadata.Port))))
		if err != nil {
			return nil, err
		}
		c.cachedProxyAddrIpIP = proxyAddrIp.AddrPort()
	}
	if metadata.Flow != "" {
		c.addonsBytes, err = proto.Marshal(&Addons{
			Flow: metadata.Flow,
		})
		if err != nil {
			return nil, err
		}
	}
	if metadata.Network == "tcp" && metadata.IsClient {
		c.writeMutex.Lock()
		c.flushTimer = time.AfterFunc(100*time.Millisecond, func() {
			// avoid the situation where the server sends messages first
			_, _ = c.Write(nil)
		})
		c.writeMutex.Unlock()
	}
	return c, nil
}

func (c *Conn) IntrinsicConn() net.Conn {
	return c.Conn
}

// reqHeader builds the request header into a small pooled buffer. The payload
// is written separately via net.Buffers so a large payload cannot inflate this
// buffer past the pool's largest bucket (the same cliff anytls hit).
func (c *Conn) reqHeader() (buf []byte) {
	addrLen := c.metadata.AddrLen()
	if !c.metadata.Mux {
		buf = pool.GetBuffer(1 + 16 + len(c.addonsBytes) + 1 + 1 + 2 + 1 + addrLen)
	} else {
		buf = pool.GetBuffer(1 + 16 + len(c.addonsBytes) + 1 + 1)
	}
	start := 0
	buf[start] = 0 // version
	start += 1
	copy(buf[start:], c.cmdKey)
	start += 16
	buf[start] = byte(len(c.addonsBytes)) // length of addons
	start += 1
	copy(buf[start:], c.addonsBytes)
	start += len(c.addonsBytes)
	if !c.metadata.Mux {
		buf[start] = vmess.NetworkToByte(c.metadata.Network) // inst
		start += 1
		binary.BigEndian.PutUint16(buf[start:], c.metadata.Port) // port
		start += 2
		buf[start] = vmess.MetadataTypeToByte(c.metadata.Type) // addr type
		start += 1
		c.metadata.PutAddr(buf[start:])
	} else {
		buf[start] = vmess.NetworkToByte("mux") // inst
	}
	return buf
}

func (c *Conn) Write(b []byte) (n int, err error) {
	// logrus.Println("VLESS CONN WRITE", hex.EncodeToString(b))
	c.writeMutex.Lock()
	defer c.writeMutex.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	if c.flushTimer != nil {
		c.flushTimer.Stop()
		c.flushTimer = nil
	}
	if c.metadata.Network == "udp" && c.metadata.Flow != XRV {
		if len(b) > math.MaxUint16 {
			return 0, netproxy.DatagramDropped(io.ErrShortBuffer)
		}
		// logrus.Println("!!!", "UDP, write")
		bLen := pool.GetBuffer(2)
		defer pool.PutBuffer(bLen)
		binary.BigEndian.PutUint16(bLen, uint16(len(b)))
		if _, err = c.write(bLen); err != nil {
			return 0, err
		}
	}
	return c.write(b)
}

func (c *Conn) write(b []byte) (n int, err error) {
	if !c.onceWrite {
		if c.metadata.IsClient {
			header := c.reqHeader()
			defer pool.PutBuffer(header)
			buffers := net.Buffers{header}
			if len(b) > 0 {
				buffers = append(buffers, b)
			}
			if _, err = buffers.WriteTo(c.Conn); err != nil {
				return 0, fmt.Errorf("write header: %w", err)
			}
			c.onceWrite = true
			return len(b), nil
		}
	}
	return c.Conn.Write(b)
}

func (c *Conn) Read(b []byte) (n int, err error) {
	c.readMutex.Lock()
	defer c.readMutex.Unlock()

	if c.metadata.Network == "udp" && c.metadata.Flow != XRV {
		bLen := pool.GetBuffer(2)
		defer pool.PutBuffer(bLen)
		if _, err = io.ReadFull(&c.readWrapper, bLen); err != nil {
			return 0, err
		}
		length := int(binary.BigEndian.Uint16(bLen))
		if len(b) < length {
			if _, discardErr := io.CopyN(io.Discard, &c.readWrapper, int64(length)); discardErr != nil {
				return 0, discardErr
			}
			return 0, netproxy.DatagramDropped(io.ErrShortBuffer)
		}
		return io.ReadFull(&c.readWrapper, b[:length])
	}

	return c.read(b)
}

func (c *Conn) read(b []byte) (n int, err error) {
	c.onceRead.Do(func() {
		if c.metadata.IsClient {
			c.readInitErr = c.ReadRespHeader()
		} else {
			c.readInitErr = c.ReadReqHeader()
		}
	})
	if c.readInitErr != nil {
		return 0, c.readInitErr
	}
	return c.Conn.Read(b)
}

func (c *Conn) ReadReqHeader() (err error) {
	buf := pool.GetBuffer(18)
	defer pool.PutBuffer(buf)
	if _, err = io.ReadFull(c.Conn, buf); err != nil {
		return err
	}
	if buf[0] != 0 {
		return fmt.Errorf("version %v is not supprted", buf[0])
	}
	if subtle.ConstantTimeCompare(c.cmdKey[:16], buf[1:17]) != 1 {
		return FailAuthErr
	}
	if _, err = io.CopyN(io.Discard, c.Conn, int64(buf[17])); err != nil { // ignore addons
		return err
	}
	buf = pool.GetBuffer(4)
	defer pool.PutBuffer(buf)
	if _, err = io.ReadFull(c.Conn, buf); err != nil {
		return err
	}
	if err = CompleteMetadataFromReader(&c.metadata, buf, c.Conn); err != nil {
		return err
	}
	return nil
}

func (c *Conn) ReadRespHeader() (err error) {
	buf := pool.GetBuffer(2)
	defer pool.PutBuffer(buf)
	if _, err = io.ReadFull(c.Conn, buf); err != nil {
		return err
	}
	if buf[0] != 0 {
		return fmt.Errorf("version %v is not supprted", buf[0])
	}
	if _, err = io.CopyN(io.Discard, c.Conn, int64(buf[1])); err != nil {
		return err
	}
	return nil
}
