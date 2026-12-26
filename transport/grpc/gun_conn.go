package grpc

import (
	"context"
	"io"
	"os"
	"sync"
	"time"

	proto "github.com/daeuniverse/outbound/pkg/gun_proto"
	"github.com/daeuniverse/outbound/pool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type gunStream interface {
	Send(*proto.Hunk) error
	Recv() (*proto.Hunk, error)
}

type RecvResp struct {
	hunk *proto.Hunk
	err  error
}

type grpcSendReq struct {
	payload []byte
	done    chan error
}

// gunConn implements the shared net.Conn stream I/O, pooled-buffer copy, and
// deadline state machine embedded by both ClientConn and ServerConn.
type gunConn struct {
	stream    gunStream
	onClose   func()
	muReading sync.Mutex // protects reading and leftover buf
	muWriting sync.Mutex // protects writing
	muSend    sync.Mutex // serializes stream.Send and ClientConn.CloseSend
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

func makeGunConn(stream gunStream, onClose func()) gunConn {
	ctx, cancel := context.WithCancel(context.Background())
	ctxRead, cancelRead := context.WithCancel(context.Background())
	ctxWrite, cancelWrite := context.WithCancel(context.Background())
	return gunConn{
		stream:      stream,
		onClose:     onClose,
		ctx:         ctx,
		cancel:      cancel,
		ctxRead:     ctxRead,
		cancelRead:  cancelRead,
		ctxWrite:    ctxWrite,
		cancelWrite: cancelWrite,
	}
}

func (c *gunConn) readCtx() context.Context {
	c.deadlineMu.Lock()
	ctx := c.ctxRead
	c.deadlineMu.Unlock()
	return ctx
}

func (c *gunConn) writeCtx() context.Context {
	c.deadlineMu.Lock()
	ctx := c.ctxWrite
	c.deadlineMu.Unlock()
	return ctx
}

func (c *gunConn) ensureSendLoop() {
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
					e := c.stream.Send(&hunk)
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

func (c *gunConn) ensureRecvLoop() {
	c.recvOnce.Do(func() {
		c.recvCh = make(chan RecvResp)
		go func() {
			defer close(c.recvCh)
			for {
				recv, e := c.stream.Recv()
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

func (c *gunConn) Read(p []byte) (n int, err error) {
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
	// Re-read ctxRead after acquiring muReading so a SetReadDeadline that
	// raced while waiting for the lock is observed before returning buffered
	// data or entering the select loop.
	ctxRead = c.readCtx()
	if ctxRead.Err() != nil {
		return 0, os.ErrDeadlineExceeded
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

func (c *gunConn) Write(p []byte) (n int, err error) {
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
	ctxWrite = c.writeCtx()
	if ctxWrite.Err() != nil {
		return 0, os.ErrDeadlineExceeded
	}
	c.ensureSendLoop()
	// Copy p into a pooled buffer owned by the persistent send loop so returning
	// early on a concurrent SetWriteDeadline never lets the caller mutate p while
	// Send reads it.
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
		// Previous send still owns done; allocate a fresh channel for the next Write.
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

func (c *gunConn) Close() error {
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
	if c.onClose != nil {
		c.onClose()
	}
	c.muReading.Lock()
	if c.buf != nil {
		pool.PutBuffer(c.buf)
		c.buf = nil
	}
	c.muReading.Unlock()
	return nil
}

// setDeadlineLocked updates one direction while preserving the context used by
// pending I/O. Only an expired context needs replacing. Caller holds deadlineMu.
func (c *gunConn) setDeadlineLocked(slot **time.Timer, ctx *context.Context, cancel *func(), t time.Time) {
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
		// Stop does not wait for a callback already blocked on deadlineMu.
		// The slot identity prevents that old epoch from cancelling new I/O.
		if *slot == timer {
			cancelDeadline()
		}
	})
	*slot = timer
}

func (c *gunConn) SetDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.setDeadlineLocked(&c.readDeadline, &c.ctxRead, &c.cancelRead, t)
	c.setDeadlineLocked(&c.writeDeadline, &c.ctxWrite, &c.cancelWrite, t)
	return nil
}

func (c *gunConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.setDeadlineLocked(&c.readDeadline, &c.ctxRead, &c.cancelRead, t)
	return nil
}

func (c *gunConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.setDeadlineLocked(&c.writeDeadline, &c.ctxWrite, &c.cancelWrite, t)
	return nil
}
