package grpc

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"time"

	proto "github.com/daeuniverse/outbound/pkg/gun_proto"
	"github.com/daeuniverse/outbound/pool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

type ServerConn struct {
	localAddr net.Addr
	tun       proto.GunService_TunServer
	muReading sync.Mutex // muReading protects reading
	muWriting sync.Mutex // muWriting protects writing
	muRecv    sync.Mutex // muReading protects recv
	muSend    sync.Mutex // muWriting protects send
	buf       []byte
	offset    int

	deadlineMu    sync.Mutex
	readDeadline  *time.Timer
	writeDeadline *time.Timer
	ctxRead       context.Context
	cancelRead    func()
	ctxWrite      context.Context
	cancelWrite   func()
	ctx           context.Context
	cancel        func()
}

func NewServerConn(tun proto.GunService_TunServer, localAddr net.Addr) *ServerConn {
	ctx, cancel := context.WithCancel(context.Background())
	ctxRead, cancelRead := context.WithCancel(context.Background())
	ctxWrite, cancelWrite := context.WithCancel(context.Background())
	return &ServerConn{
		tun:         tun,
		localAddr:   localAddr,
		ctx:         ctx,
		cancel:      cancel,
		ctxRead:     ctxRead,
		cancelRead:  cancelRead,
		ctxWrite:    ctxWrite,
		cancelWrite: cancelWrite,
	}
}

func (c *ServerConn) readCtx() context.Context {
	c.deadlineMu.Lock()
	ctx := c.ctxRead
	c.deadlineMu.Unlock()
	return ctx
}

func (c *ServerConn) writeCtx() context.Context {
	c.deadlineMu.Lock()
	ctx := c.ctxWrite
	c.deadlineMu.Unlock()
	return ctx
}

func (c *ServerConn) Read(p []byte) (n int, err error) {
	ctxRead := c.readCtx()
	select {
	case <-ctxRead.Done():
		return 0, os.ErrDeadlineExceeded
	case <-c.ctx.Done():
		return 0, io.EOF
	default:
	}

	c.muReading.Lock()
	defer c.muReading.Unlock()
	if c.buf != nil {
		n = copy(p, c.buf[c.offset:])
		c.offset += n
		if c.offset == len(c.buf) {
			pool.PutBuffer(c.buf)
			c.buf = nil
		}
		return n, nil
	}
	// set 1 to avoid channel leak
	readDone := make(chan RecvResp, 1)
	// pass channel to the function to avoid closure leak
	go func(readDone chan RecvResp) {
		// FIXME: not really abort the send so there is some problems when recover
		c.muRecv.Lock()
		defer c.muRecv.Unlock()
		recv, e := c.tun.Recv()
		readDone <- RecvResp{
			hunk: recv,
			err:  e,
		}
	}(readDone)
	select {
	case <-ctxRead.Done():
		return 0, os.ErrDeadlineExceeded
	case <-c.ctx.Done():
		return 0, io.EOF
	case recvResp := <-readDone:
		err = recvResp.err
		if err != nil {
			if code := status.Code(err); code == codes.Unavailable || code == codes.OutOfRange {
				err = io.EOF
			}
			return 0, err
		}
		n = copy(p, recvResp.hunk.Data)
		if rem := len(recvResp.hunk.Data) - n; rem > 0 {
			c.buf = pool.GetBuffer(rem)
			copy(c.buf, recvResp.hunk.Data[n:])
			c.offset = 0
		}
		return n, nil
	}
}

func (c *ServerConn) Write(p []byte) (n int, err error) {
	ctxWrite := c.writeCtx()
	select {
	case <-ctxWrite.Done():
		return 0, os.ErrDeadlineExceeded
	case <-c.ctx.Done():
		return 0, io.EOF
	default:
	}

	c.muWriting.Lock()
	defer c.muWriting.Unlock()
	payload := pool.GetBuffer(len(p))
	copy(payload, p)
	// set 1 to avoid channel leak
	sendDone := make(chan error, 1)
	// pass channel to the function to avoid closure leak
	go func(sendDone chan error, payload []byte) {
		defer pool.PutBuffer(payload)
		// FIXME: not really abort the send so there is some problems when recover
		c.muSend.Lock()
		defer c.muSend.Unlock()
		e := c.tun.Send(&proto.Hunk{Data: payload})
		sendDone <- e
	}(sendDone, payload)
	select {
	case <-ctxWrite.Done():
		return 0, os.ErrDeadlineExceeded
	case <-c.ctx.Done():
		return 0, io.EOF
	case err = <-sendDone:
		if err != nil {
			if code := status.Code(err); code == codes.Unavailable || code == codes.OutOfRange {
				err = io.EOF
			}
			return 0, err
		}
		return len(p), nil
	}
}

func (c *ServerConn) Close() error {
	c.deadlineMu.Lock()
	if c.readDeadline != nil {
		c.readDeadline.Stop()
		c.readDeadline = nil
	}
	if c.writeDeadline != nil {
		c.writeDeadline.Stop()
		c.writeDeadline = nil
	}
	c.deadlineMu.Unlock()
	select {
	case <-c.ctx.Done():
	default:
		c.cancel()
	}
	// Cancel first so a Read parked in Recv returns and releases muReading;
	// then return a partially consumed hunk buffer to the pool.
	c.muReading.Lock()
	if c.buf != nil {
		pool.PutBuffer(c.buf)
		c.buf = nil
	}
	c.muReading.Unlock()
	return nil
}
func (c *ServerConn) LocalAddr() net.Addr {
	return c.localAddr
}
func (c *ServerConn) RemoteAddr() net.Addr {
	p, ok := peer.FromContext(c.tun.Context())
	if !ok || p == nil {
		return nil
	}
	return p.Addr
}

func (c *ServerConn) setDeadlineLocked(slot **time.Timer, ctx *context.Context, cancel *func(), t time.Time) {
	if *slot != nil {
		(*slot).Stop()
		*slot = nil
	}
	if !t.IsZero() && !t.After(time.Now()) {
		(*cancel)()
		return
	}
	if (*ctx).Err() != nil {
		*ctx, *cancel = context.WithCancel(context.Background())
	}
	if t.IsZero() {
		return
	}
	cancelDeadline := *cancel
	var timer *time.Timer
	timer = time.AfterFunc(time.Until(t), func() {
		c.deadlineMu.Lock()
		defer c.deadlineMu.Unlock()
		if *slot == timer {
			cancelDeadline()
		}
	})
	*slot = timer
}

func (c *ServerConn) SetDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.setDeadlineLocked(&c.readDeadline, &c.ctxRead, &c.cancelRead, t)
	c.setDeadlineLocked(&c.writeDeadline, &c.ctxWrite, &c.cancelWrite, t)
	return nil
}

func (c *ServerConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.setDeadlineLocked(&c.readDeadline, &c.ctxRead, &c.cancelRead, t)
	return nil
}

func (c *ServerConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.setDeadlineLocked(&c.writeDeadline, &c.ctxWrite, &c.cancelWrite, t)
	return nil
}

type Server struct {
	*grpc.Server
	proto.UnimplementedGunServiceServer
	LocalAddr  net.Addr
	HandleConn func(conn net.Conn) error
}

func (g Server) Tun(tun proto.GunService_TunServer) error {
	if err := g.HandleConn(NewServerConn(tun, g.LocalAddr)); err != nil {
		return err
	}
	return nil
}

func (g Server) TunDatagram(datagramServer proto.GunService_TunDatagramServer) error {
	return nil
}
