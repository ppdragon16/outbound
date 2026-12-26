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
	"github.com/daeuniverse/outbound/protocol"
)

// maxFailedPolls bounds consecutive failed polls: after this many the
// session is finished instead of retrying forever against a dead
// endpoint.
const maxFailedPolls = 8

type assemblerClient struct {
	tripper Tripper

	config *config
}

func newAssemblerClient(tripper Tripper, config *config) *assemblerClient {
	return &assemblerClient{
		tripper: tripper,
		config:  config,
	}
}

func (c *assemblerClient) NewSession(ctx context.Context) (Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sessionID := make([]byte, 16)
	_, err := io.ReadFull(rand.Reader, sessionID)
	if err != nil {
		return nil, err
	}

	// Decouple session lifetime from the caller's dial timeout context so the
	// returned net.Conn stays alive after DialContext's timeout/cancel completes.
	sessionContext, finish := context.WithCancel(context.WithoutCancel(ctx))

	session := &assemblerClientSession{
		sessionID:     sessionID,
		ctx:           sessionContext,
		tripper:       c.tripper,
		finish:        finish,
		readBuffer:    bytes.NewBuffer(nil),
		writerChan:    make(chan []byte),
		readerChan:    make(chan []byte, 16),
		assembler:     c,
		localAddr:     &net.TCPAddr{},
		remoteAddr:    &net.TCPAddr{},
		readDeadline:  protocol.MakeDeadline(),
		writeDeadline: protocol.MakeDeadline(),
	}

	go session.keepRunning()

	return session, nil
}

type assemblerClientSession struct {
	sessionID        []byte
	currentWriteWait int

	assembler  *assemblerClient
	tripper    Tripper
	readBuffer *bytes.Buffer
	sendBuffer bytes.Buffer
	writerChan chan []byte
	readerChan chan []byte
	ctx        context.Context
	finish     func()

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
	return &net.TCPAddr{}
}

func (s *assemblerClientSession) RemoteAddr() net.Addr {
	if s.remoteAddr != nil {
		return s.remoteAddr
	}
	return &net.TCPAddr{}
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

func (s *assemblerClientSession) keepRunning() {
	s.currentWriteWait = int(s.assembler.config.InitialPollingIntervalMs)
	for s.ctx.Err() == nil {
		s.runOnce()
	}
}

func (s *assemblerClientSession) runOnce() {
	if s.sendBuffer.Cap() > 2*int(s.assembler.config.MaxWriteSize) {
		s.sendBuffer = bytes.Buffer{}
	} else {
		s.sendBuffer.Reset()
	}
	sendBuffer := &s.sendBuffer
	if s.currentWriteWait != 0 {
		waitTimer := time.NewTimer(time.Millisecond * time.Duration(s.currentWriteWait))
		defer waitTimer.Stop()
		waitForFirstWrite := true
	copyFromWriterLoop:
		for {
			select {
			case <-s.ctx.Done():
				return
			case data := <-s.writerChan:
				sendBuffer.Write(data)
				if sendBuffer.Len() >= int(s.assembler.config.MaxWriteSize) {
					break copyFromWriterLoop
				}
				if waitForFirstWrite {
					waitForFirstWrite = false
					if !waitTimer.Stop() {
						select {
						case <-waitTimer.C:
						default:
						}
					}
					waitTimer.Reset(time.Millisecond * time.Duration(s.assembler.config.WaitSubsequentWriteMs))
				}
			case <-waitTimer.C:
				break copyFromWriterLoop
			}
		}
	} else {
	drainWriterLoop:
		for sendBuffer.Len() < int(s.assembler.config.MaxWriteSize) {
			select {
			case data := <-s.writerChan:
				sendBuffer.Write(data)
			default:
				break drainWriterLoop
			}
		}
	}

	firstRound := true
	pollConnection := true
	for sendBuffer.Len() != 0 || firstRound {
		firstRound = false
		sendAmount := min(sendBuffer.Len(), int(s.assembler.config.MaxWriteSize))
		data := sendBuffer.Next(sendAmount)
		if len(data) != 0 {
			pollConnection = false
		}
		failedPolls := 0
		for {
			ctx, cancel := netproxy.NewDialTimeoutContextFrom(s.ctx)
			resp, err := s.tripper.RoundTrip(ctx, Request{Data: data, ConnectionTag: s.sessionID})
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
				retryTimer := time.NewTimer(time.Millisecond * time.Duration(s.assembler.config.FailedRetryIntervalMs))
				select {
				case <-s.ctx.Done():
					retryTimer.Stop()
					return
				case <-retryTimer.C:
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
	if s.readBuffer.Len() == 0 {
		select {
		case <-s.ctx.Done():
			// Session finished (idle cap or Close): report EOF so callers
			// treat it as a clean stream end rather than a transport error.
			return 0, io.EOF
		case <-dlCh:
			return 0, os.ErrDeadlineExceeded
		case data := <-s.readerChan:
			s.readBuffer.Write(data)
		}
	}
	n, err = s.readBuffer.Read(p)
	if err == io.EOF {
		s.readBuffer.Reset()
		return 0, nil
	}
	return
}

func (s *assemblerClientSession) Write(p []byte) (n int, err error) {
	dlCh := s.writeDeadline.Wait()
	select {
	case <-dlCh:
		return 0, os.ErrDeadlineExceeded
	default:
	}
	buf := make([]byte, len(p))
	copy(buf, p)
	select {
	case <-s.ctx.Done():
		return 0, s.ctx.Err()
	case <-dlCh:
		return 0, os.ErrDeadlineExceeded
	case s.writerChan <- buf:
		return len(p), nil
	}
}

func (s *assemblerClientSession) Close() error {
	s.readDeadline.Set(time.Time{})
	s.writeDeadline.Set(time.Time{})
	s.finish()
	return nil
}
