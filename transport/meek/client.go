package meek

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"os"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
)

var emptyTCPAddr = &net.TCPAddr{}

// maxFailedPolls bounds consecutive failed polls: after this many the
// session is finished instead of retrying forever against a dead
// endpoint.
const maxFailedPolls = 8

type assemblerClient struct {
	tripper Tripper

	config *config
}

func newAssemblerClient(tripper Tripper, config *config) assemblerClient {
	return assemblerClient{
		tripper: tripper,
		config:  config,
	}
}

func (c assemblerClient) NewSession(ctx context.Context) (Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var (
		sessionContext context.Context
		finish         func()
	)
	// Decouple session lifetime from the caller's dial timeout context so the
	// returned net.Conn stays alive after DialContext's timeout/cancel completes.
	sessionContext, finish = context.WithCancel(context.WithoutCancel(ctx))

	session := &assemblerClientSession{
		ctx:           sessionContext,
		tripper:       c.tripper,
		finish:        finish,
		writerChan:    make(chan []byte),
		readerChan:    make(chan []byte, 16),
		assembler:     c,
		localAddr:     emptyTCPAddr,
		remoteAddr:    emptyTCPAddr,
		readDeadline:  protocol.MakeDeadline(),
		writeDeadline: protocol.MakeDeadline(),
	}
	if _, err := io.ReadFull(rand.Reader, session.sessionID[:]); err != nil {
		finish()
		return nil, err
	}

	go session.keepRunning()

	return session, nil
}

type assemblerClientSession struct {
	sessionID        [16]byte
	currentWriteWait int

	assembler   assemblerClient
	tripper     Tripper
	readPending []byte
	readOff     int
	writerChan  chan []byte
	readerChan  chan []byte
	waitTimer   *time.Timer
	sendBuffer  bytes.Buffer
	ctx         context.Context
	finish      func()

	localAddr     net.Addr
	remoteAddr    net.Addr
	readDeadline  protocol.Deadline
	writeDeadline protocol.Deadline
}

var _ net.Conn = (*assemblerClientSession)(nil)

func (s *assemblerClientSession) LocalAddr() net.Addr {
	if s.localAddr != nil {
		return s.localAddr
	}
	return emptyTCPAddr
}

func (s *assemblerClientSession) RemoteAddr() net.Addr {
	if s.remoteAddr != nil {
		return s.remoteAddr
	}
	return emptyTCPAddr
}

func (s *assemblerClientSession) SetDeadline(t time.Time) error {
	s.readDeadline.Set(t)
	s.writeDeadline.Set(t)
	return nil
}

func (s *assemblerClientSession) SetReadDeadline(t time.Time) error {
	s.readDeadline.Set(t)
	return nil
}

func (s *assemblerClientSession) SetWriteDeadline(t time.Time) error {
	s.writeDeadline.Set(t)
	return nil
}

func (s *assemblerClientSession) armWaitTimer(d time.Duration) <-chan time.Time {
	if s.waitTimer == nil {
		s.waitTimer = time.NewTimer(d)
	} else {
		if !s.waitTimer.Stop() {
			select {
			case <-s.waitTimer.C:
			default:
			}
		}
		s.waitTimer.Reset(d)
	}
	return s.waitTimer.C
}

func (s *assemblerClientSession) keepRunning() {
	defer func() {
		if s.waitTimer != nil {
			s.waitTimer.Stop()
		}
	}()
	s.currentWriteWait = int(s.assembler.config.InitialPollingIntervalMs)
	for s.ctx.Err() == nil {
		s.runOnce()
	}
}

func (s *assemblerClientSession) runOnce() {
	// Accumulate caller chunks into the session's value sendBuffer; before
	// handing payload bytes to net/http RoundTrip we copy into a fresh slice
	// (only when non-empty) so a cancelled RoundTrip cannot race with reuse.
	s.sendBuffer.Reset()
	if s.currentWriteWait != 0 {
		waitCh := s.armWaitTimer(time.Millisecond * time.Duration(s.currentWriteWait))
		waitForFirstWrite := true
	copyFromWriterLoop:
		for {
			select {
			case <-s.ctx.Done():
				return
			case data := <-s.writerChan:
				s.sendBuffer.Write(data)
				pool.PutBuffer(data)
				if s.sendBuffer.Len() >= int(s.assembler.config.MaxWriteSize) {
					break copyFromWriterLoop
				}
				if waitForFirstWrite {
					waitForFirstWrite = false
					waitCh = s.armWaitTimer(time.Millisecond * time.Duration(s.assembler.config.WaitSubsequentWriteMs))
				}
			case <-waitCh:
				break copyFromWriterLoop
			}
		}
	} else {
	drainWriterLoop:
		for s.sendBuffer.Len() < int(s.assembler.config.MaxWriteSize) {
			select {
			case data := <-s.writerChan:
				s.sendBuffer.Write(data)
				pool.PutBuffer(data)
			default:
				break drainWriterLoop
			}
		}
	}

	firstRound := true
	pollConnection := true
	for s.sendBuffer.Len() != 0 || firstRound {
		firstRound = false
		sendAmount := min(s.sendBuffer.Len(), int(s.assembler.config.MaxWriteSize))
		var data []byte
		if sendAmount > 0 {
			data = make([]byte, sendAmount)
			copy(data, s.sendBuffer.Next(sendAmount))
			pollConnection = false
		}
		failedPolls := 0
		for {
			ctx, cancel := netproxy.NewDialTimeoutContextFrom(s.ctx)
			resp, err := s.tripper.RoundTrip(ctx, Request{Data: data, ConnectionTag: s.sessionID[:]})
			cancel()
			if err != nil {
				if s.ctx.Err() != nil {
					return
				}
				failedPolls++
				if failedPolls >= maxFailedPolls {
					s.finish()
					return
				}
				retryCh := s.armWaitTimer(time.Millisecond * time.Duration(s.assembler.config.FailedRetryIntervalMs))
				select {
				case <-s.ctx.Done():
					return
				case <-retryCh:
				}
				continue
			}
			if len(resp.Data) != 0 {
				select {
				case s.readerChan <- resp.Data:
				case <-s.ctx.Done():
					return
				}
				pollConnection = false
			}
			break
		}
	}
	if pollConnection {
		s.currentWriteWait = min(int(s.assembler.config.BackoffFactor*float32(s.currentWriteWait)), int(s.assembler.config.MaxPollingIntervalMs))
		if s.currentWriteWait < int(s.assembler.config.MinPollingIntervalMs) {
			s.currentWriteWait = int(s.assembler.config.MinPollingIntervalMs)
		}
	} else {
		s.currentWriteWait = int(0)
	}
}

func (s *assemblerClientSession) Read(p []byte) (n int, err error) {
	dlCh := s.readDeadline.Wait()
	select {
	case <-dlCh:
		return 0, os.ErrDeadlineExceeded
	default:
	}
	if s.readOff >= len(s.readPending) {
		select {
		case <-s.ctx.Done():
			// Session finished (idle cap or Close): report EOF so callers
			// treat it as a clean stream end rather than a transport error.
			return 0, io.EOF
		case <-dlCh:
			return 0, os.ErrDeadlineExceeded
		case data := <-s.readerChan:
			s.readPending = data
			s.readOff = 0
		}
	}
	n = copy(p, s.readPending[s.readOff:])
	s.readOff += n
	if s.readOff >= len(s.readPending) {
		// Release the response slice immediately so a 4 MiB body is never retained.
		s.readPending = nil
		s.readOff = 0
	}
	return n, nil
}

func (s *assemblerClientSession) Write(p []byte) (n int, err error) {
	dlCh := s.writeDeadline.Wait()
	select {
	case <-dlCh:
		return 0, os.ErrDeadlineExceeded
	default:
	}
	buf := pool.GetBuffer(len(p))
	copy(buf, p)
	select {
	case <-s.ctx.Done():
		pool.PutBuffer(buf)
		return 0, s.ctx.Err()
	case <-dlCh:
		pool.PutBuffer(buf)
		return 0, os.ErrDeadlineExceeded
	case s.writerChan <- buf:
		return len(p), nil
	}
}

func (s *assemblerClientSession) Close() error {
	s.readDeadline.Close()
	s.writeDeadline.Close()
	s.finish()
	return nil
}
