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

	recvOnce sync.Once
	recvCh   chan RecvResp

	sendOnce   sync.Once
	sendReqCh  chan grpcSendReq
	sendClosed chan struct{}
	sendDone   chan error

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

func (c *ServerConn) ensureSendLoop() {
	c.sendOnce.Do(func() {
		c.sendReqCh = make(chan grpcSendReq)
		c.sendClosed = make(chan struct{})
		c.sendDone = make(chan error, 1)
		go func() {
			defer close(c.sendClosed)
			var hunk proto.Hunk
			for {
				select {
				case <-c.ctx.Done():
					return
				case req := <-c.sendReqCh:
					hunk.Data = req.payload
					c.muSend.Lock()
					e := c.tun.Send(&hunk)
					c.muSend.Unlock()
					hunk.Data = nil
					pool.PutBuffer(req.payload)
					req.done <- e
					if e != nil {
						return
					}
				}
			}
		}()
	})
}

func (c *ServerConn) ensureRecvLoop() {
	c.recvOnce.Do(func() {
		c.recvCh = make(chan RecvResp)
		go func() {
			defer close(c.recvCh)
			for {
				c.muRecv.Lock()
				recv, e := c.tun.Recv()
				c.muRecv.Unlock()
				select {
				case c.recvCh <- RecvResp{hunk: recv, err: e}:
				case <-c.ctx.Done():
					return
				}
				if e != nil {
					return
				}
			}
		}()
	})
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
	if c.ctx.Err() != nil {
		return 0, io.EOF
	}
	if c.buf != nil {
		n = copy(p, c.buf[c.offset:])
		c.offset += n
		if c.offset == len(c.buf) {
			pool.PutBuffer(c.buf)
			c.buf = nil
		}
		return n, nil
	}
	c.ensureRecvLoop()
	for {
		select {
		case <-ctxRead.Done():
			return 0, os.ErrDeadlineExceeded
		case <-c.ctx.Done():
			return 0, io.EOF
		case recvResp, ok := <-c.recvCh:
			if !ok {
				return 0, io.EOF
			}
			err = recvResp.err
			if err != nil {
				if code := status.Code(err); code == codes.Unavailable || code == codes.OutOfRange {
					err = io.EOF
				}
				return 0, err
			}
			if recvResp.hunk == nil || len(recvResp.hunk.Data) == 0 {
				if len(p) == 0 {
					return 0, nil
				}
				continue
			}
			n = copy(p, recvResp.hunk.Data)
			if rem := len(recvResp.hunk.Data) - n; rem > 0 {
				if c.ctx.Err() == nil {
					c.buf = pool.GetBuffer(rem)
					copy(c.buf, recvResp.hunk.Data[n:])
					c.offset = 0
				}
			}
			return n, nil
		}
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
	if c.ctx.Err() != nil {
		return 0, io.EOF
	}
	if ctxWrite.Err() != nil {
		return 0, os.ErrDeadlineExceeded
	}
	c.ensureSendLoop()
	payload := pool.GetBuffer(len(p))
	copy(payload, p)
	done := c.sendDone
	select {
	case c.sendReqCh <- grpcSendReq{payload: payload, done: done}:
	case <-ctxWrite.Done():
		pool.PutBuffer(payload)
		return 0, os.ErrDeadlineExceeded
	case <-c.sendClosed:
		pool.PutBuffer(payload)
		return 0, io.EOF
	case <-c.ctx.Done():
		pool.PutBuffer(payload)
		return 0, io.EOF
	}
	select {
	case <-ctxWrite.Done():
		c.sendDone = make(chan error, 1)
		return 0, os.ErrDeadlineExceeded
	case <-c.ctx.Done():
		return 0, io.EOF
	case err = <-done:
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
	// Cancel c.ctx BEFORE acquiring deadlineMu so any concurrent Set*Deadline
	// observes c.ctx.Err() != nil and cannot arm a new timer after cleanup.
	select {
	case <-c.ctx.Done():
	default:
		c.cancel()
	}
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
	if c.ctx.Err() != nil {
		return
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
