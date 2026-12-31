package yamux

import (
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/pool"
)

type dataFrame struct {
	hdr     header
	payload []byte // pooled buffer when non-nil
}

// Session multiplexes many logical Streams over a single reliable net.Conn
// using the Yamux v0 framing protocol.
type Session struct {
	conn   net.Conn
	client bool

	streamMu     sync.Mutex
	streams      map[uint32]*Stream
	nextStreamID uint32
	idExhausted  bool
	onIdle       func()

	remoteGoAway atomic.Bool
	closed       atomic.Bool
	goAwayCode   atomic.Uint32
	closeOnce    sync.Once
	closeErr     error
	die          chan struct{}
	sendDone     chan struct{}

	// ctrlMu + ctrlQueue (head-indexed ring slice) guarantees recvLoop never
	// blocks when enqueueing prioritized control frames while staying O(1) pop
	// and bounded by maxCtrlQueueLen.
	ctrlMu     sync.Mutex
	ctrlQueue  []header
	ctrlHead   int
	ctrlNotify chan struct{}

	// dataMu guards dataQueue/dataHead/dataClosed so sendLoop teardown can never
	// race against stream enqueueData (no leaked pooled buffers or false nil writes).
	dataMu     sync.Mutex
	dataQueue  []dataFrame
	dataHead   int
	dataClosed bool
	dataReady  chan struct{}
	dataSpace  chan struct{}
	acceptCh   chan *Stream

	acceptIncomingEnabled bool
	keepAliveInterval     time.Duration
	keepAliveTimeout      time.Duration

	pingMu     sync.Mutex
	nextPingID uint32
	pings      map[uint32]chan struct{}

	wg sync.WaitGroup
}

// Client wraps conn as a Yamux v0 client session.
func Client(conn net.Conn) *Session {
	return newSession(conn, true)
}

// Server wraps conn as a Yamux v0 server session.
func Server(conn net.Conn) *Session {
	return newSession(conn, false)
}

func newSession(conn net.Conn, isClient bool) *Session {
	nextID := uint32(2)
	if isClient {
		nextID = 1
	}
	s := &Session{
		conn:                  conn,
		client:                isClient,
		acceptIncomingEnabled: !isClient,
		streams:               make(map[uint32]*Stream),
		nextStreamID:          nextID,
		die:                   make(chan struct{}),
		sendDone:              make(chan struct{}),
		ctrlNotify:            make(chan struct{}, 1),
		dataReady:             make(chan struct{}, 1),
		dataSpace:             make(chan struct{}, 1),
		acceptCh:              make(chan *Stream, acceptBacklog),
		pings:                 make(map[uint32]chan struct{}),
	}
	if isClient {
		s.keepAliveInterval = 30 * time.Second
		s.keepAliveTimeout = 10 * time.Second
		s.wg.Add(1)
		go s.keepAliveLoop()
	}
	s.wg.Add(2)
	go s.recvLoop()
	go s.sendLoop()
	return s
}

func (s *Session) keepAliveLoop() {
	defer s.wg.Done()
	t := time.NewTimer(s.keepAliveInterval)
	defer t.Stop()
	for {
		select {
		case <-s.die:
			return
		case <-t.C:
			if _, err := s.Ping(s.keepAliveTimeout); err != nil {
				_ = s.Close()
				return
			}
			t.Reset(s.keepAliveInterval)
		}
	}
}

// tryEnqueueData pushes df into the bounded FIFO data queue unless full or closed.
func (s *Session) tryEnqueueData(df dataFrame) (ok bool, closed bool) {
	s.dataMu.Lock()
	if s.dataClosed {
		s.dataMu.Unlock()
		return false, true
	}
	if len(s.dataQueue)-s.dataHead >= dataQueueSize {
		s.dataMu.Unlock()
		return false, false
	}
	if s.dataHead > 0 && s.dataHead == len(s.dataQueue) {
		s.dataQueue = s.dataQueue[:0]
		s.dataHead = 0
	} else if s.dataHead > 32 && s.dataHead >= len(s.dataQueue)/2 {
		n := copy(s.dataQueue, s.dataQueue[s.dataHead:])
		clear(s.dataQueue[n:])
		s.dataQueue = s.dataQueue[:n]
		s.dataHead = 0
	}
	s.dataQueue = append(s.dataQueue, df)
	s.dataMu.Unlock()
	select {
	case s.dataReady <- struct{}{}:
	default:
	}
	return true, false
}

func (s *Session) popData() (dataFrame, bool) {
	s.dataMu.Lock()
	if s.dataHead >= len(s.dataQueue) {
		s.dataQueue = s.dataQueue[:0]
		s.dataHead = 0
		s.dataMu.Unlock()
		return dataFrame{}, false
	}
	df := s.dataQueue[s.dataHead]
	s.dataQueue[s.dataHead] = dataFrame{}
	s.dataHead++
	more := s.dataHead < len(s.dataQueue)
	if !more {
		s.dataQueue = s.dataQueue[:0]
		s.dataHead = 0
	}
	s.dataMu.Unlock()
	if more {
		select {
		case s.dataReady <- struct{}{}:
		default:
		}
	}
	s.signalDataSpace()
	return df, true
}

func (s *Session) signalDataSpace() {
	select {
	case s.dataSpace <- struct{}{}:
	default:
	}
}

func (s *Session) drainDataOnExit() {
	s.dataMu.Lock()
	s.dataClosed = true
	for i := s.dataHead; i < len(s.dataQueue); i++ {
		if s.dataQueue[i].payload != nil {
			pool.PutBuffer(s.dataQueue[i].payload)
		}
	}
	clear(s.dataQueue)
	s.dataQueue = s.dataQueue[:0]
	s.dataHead = 0
	s.dataMu.Unlock()
}

// SetOnIdle registers a callback invoked whenever the active stream count drops to 0.
func (s *Session) SetOnIdle(fn func()) {
	s.streamMu.Lock()
	s.onIdle = fn
	s.streamMu.Unlock()
}

// OpenStream allocates a new logical stream and queues a SYN frame.
func (s *Session) OpenStream() (*Stream, error) {
	if s.IsClosed() {
		return nil, ErrSessionShutdown
	}
	if s.remoteGoAway.Load() {
		return nil, ErrStreamsExhausted
	}
	s.streamMu.Lock()
	if s.closed.Load() {
		s.streamMu.Unlock()
		return nil, ErrSessionShutdown
	}
	if s.idExhausted || s.remoteGoAway.Load() {
		s.streamMu.Unlock()
		return nil, ErrStreamsExhausted
	}
	id := s.nextStreamID
	if id > math.MaxUint32-2 {
		s.idExhausted = true
	} else {
		s.nextStreamID += 2
	}
	st := newStream(s, id, false)
	s.streams[id] = st
	s.streamMu.Unlock()

	s.enqueueCtrl(makeHeader(typeWindowUpdate, flagSYN, id, 0))
	return st, nil
}

// AcceptStream waits for and returns the next peer-initiated stream.
func (s *Session) AcceptStream() (*Stream, error) {
	select {
	case st := <-s.acceptCh:
		if !st.isResetOrClosed() {
			st.sendACKIfNeeded()
		}
		return st, nil
	case <-s.die:
		return nil, ErrSessionShutdown
	}
}

// NumStreams returns the number of currently open streams in the session.
func (s *Session) NumStreams() int {
	s.streamMu.Lock()
	n := len(s.streams)
	s.streamMu.Unlock()
	return n
}

// IsClosed reports whether the session has been closed.
func (s *Session) IsClosed() bool {
	return s.closed.Load()
}

// IsStreamIDFull reports whether no new streams can be opened on this session.
func (s *Session) IsStreamIDFull() bool {
	s.streamMu.Lock()
	full := s.idExhausted
	s.streamMu.Unlock()
	return full || s.remoteGoAway.Load()
}

// Ping sends a Yamux Ping SYN frame and waits for the matching ACK or timeout.
func (s *Session) Ping(timeout time.Duration) (time.Duration, error) {
	if s.IsClosed() {
		return 0, ErrSessionShutdown
	}
	ch := make(chan struct{}, 1)
	s.pingMu.Lock()
	s.nextPingID++
	id := s.nextPingID
	s.pings[id] = ch
	s.pingMu.Unlock()

	defer func() {
		s.pingMu.Lock()
		delete(s.pings, id)
		s.pingMu.Unlock()
	}()

	start := time.Now()
	s.enqueueCtrl(makeHeader(typePing, flagSYN, 0, id))

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
		return time.Since(start), nil
	case <-s.die:
		return 0, ErrSessionShutdown
	case <-timer.C:
		return 0, ErrTimeout
	}
}

// Close sends a best-effort GoAway frame (serialized via sendLoop) and tears
// down the session and conn.
func (s *Session) Close() error {
	return s.closeWithCode(goAwayNormal)
}

func (s *Session) closeWithProtoErr() {
	_ = s.closeWithCode(goAwayProtoErr)
}

func (s *Session) closeWithCode(code uint32) error {
	s.closeOnce.Do(func() {
		s.goAwayCode.Store(code)
		s.closed.Store(true)
		close(s.die)

		// Give sendLoop a brief window to emit GoAway without ever racing
		// direct socket writes against in-flight data frames.
		t := time.NewTimer(60 * time.Millisecond)
		select {
		case <-s.sendDone:
			t.Stop()
		case <-t.C:
		}
		s.closeErr = s.conn.Close()

		s.streamMu.Lock()
		streams := make([]*Stream, 0, len(s.streams))
		for id, st := range s.streams {
			streams = append(streams, st)
			delete(s.streams, id)
		}
		s.streamMu.Unlock()
		for _, st := range streams {
			st.forceClose()
		}
	})
	return s.closeErr
}

func (s *Session) removeStream(id uint32) {
	s.streamMu.Lock()
	if _, ok := s.streams[id]; !ok {
		s.streamMu.Unlock()
		return
	}
	delete(s.streams, id)
	idle := len(s.streams) == 0 && !s.closed.Load()
	fn := s.onIdle
	s.streamMu.Unlock()
	if idle && fn != nil {
		fn()
	}
}

func (s *Session) enqueueCtrl(h header) {
	if s.closed.Load() {
		return
	}
	s.ctrlMu.Lock()
	if len(s.ctrlQueue)-s.ctrlHead >= maxCtrlQueueLen {
		s.ctrlMu.Unlock()
		go s.closeWithProtoErr()
		return
	}
	if s.ctrlHead > 0 && s.ctrlHead == len(s.ctrlQueue) {
		s.ctrlQueue = s.ctrlQueue[:0]
		s.ctrlHead = 0
	} else if s.ctrlHead > 64 && s.ctrlHead >= len(s.ctrlQueue)/2 {
		n := copy(s.ctrlQueue, s.ctrlQueue[s.ctrlHead:])
		s.ctrlQueue = s.ctrlQueue[:n]
		s.ctrlHead = 0
	}
	s.ctrlQueue = append(s.ctrlQueue, h)
	s.ctrlMu.Unlock()
	select {
	case s.ctrlNotify <- struct{}{}:
	default:
	}
}

func (s *Session) popCtrl() (header, bool) {
	s.ctrlMu.Lock()
	if s.ctrlHead >= len(s.ctrlQueue) {
		s.ctrlQueue = s.ctrlQueue[:0]
		s.ctrlHead = 0
		s.ctrlMu.Unlock()
		return header{}, false
	}
	h := s.ctrlQueue[s.ctrlHead]
	s.ctrlHead++
	if s.ctrlHead >= len(s.ctrlQueue) {
		s.ctrlQueue = s.ctrlQueue[:0]
		s.ctrlHead = 0
	} else {
		select {
		case s.ctrlNotify <- struct{}{}:
		default:
		}
	}
	s.ctrlMu.Unlock()
	return h, true
}

func (s *Session) sendLoop() {
	writeFailed := false
	defer s.wg.Done()
	defer close(s.sendDone)
	defer func() {
		// Emit best-effort GoAway serialized with all prior writes.
		if !writeFailed {
			hdr := makeHeader(typeGoAway, 0, 0, s.goAwayCode.Load())
			_ = s.conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
			_, _ = s.conn.Write(hdr[:])
			_ = s.conn.SetWriteDeadline(time.Time{})
		}
		// Drain any queued pooled buffers atomically with closing the queue.
		s.drainDataOnExit()
	}()

	var bufs net.Buffers
	var vec [2][]byte
	for {
		// Prioritize control frames over data frames.
		if h, ok := s.popCtrl(); ok {
			if _, err := s.conn.Write(h[:]); err != nil {
				writeFailed = true
				go func() { _ = s.Close() }()
				return
			}
			continue
		}
		if df, ok := s.popData(); ok {
			if df.payload != nil {
				vec[0] = df.hdr[:]
				vec[1] = df.payload
				bufs = vec[:2]
				_, err := bufs.WriteTo(s.conn)
				vec = [2][]byte{}
				bufs = nil
				pool.PutBuffer(df.payload)
				if err != nil {
					writeFailed = true
					go func() { _ = s.Close() }()
					return
				}
			} else {
				if _, err := s.conn.Write(df.hdr[:]); err != nil {
					writeFailed = true
					go func() { _ = s.Close() }()
					return
				}
			}
			continue
		}
		select {
		case <-s.die:
			return
		case <-s.ctrlNotify:
		case <-s.dataReady:
		}
	}
}

func (s *Session) recvLoop() {
	defer s.wg.Done()
	defer func() {
		_ = s.Close()
	}()

	var hdr header
	for {
		if _, err := io.ReadFull(s.conn, hdr[:]); err != nil {
			return
		}
		if hdr.version() != protoVersion {
			s.closeWithProtoErr()
			return
		}
		switch hdr.msgType() {
		case typePing:
			flags := hdr.flags()
			id := hdr.length()
			if flags&flagSYN != 0 {
				s.enqueueCtrl(makeHeader(typePing, flagACK, 0, id))
			} else if flags&flagACK != 0 {
				s.pingMu.Lock()
				ch := s.pings[id]
				s.pingMu.Unlock()
				if ch != nil {
					select {
					case ch <- struct{}{}:
					default:
					}
				}
			}
		case typeGoAway:
			s.remoteGoAway.Store(true)
			if hdr.length() != goAwayNormal {
				return
			}
		case typeWindowUpdate:
			s.handleWindowUpdate(hdr)
		case typeData:
			if err := s.handleData(hdr); err != nil {
				return
			}
		default:
			s.closeWithProtoErr()
			return
		}
	}
}

func (s *Session) acceptIncoming(id uint32) (*Stream, bool) {
	// Reject incoming SYN when peer-initiated streams are disabled (clients)
	// or when the stream ID parity is invalid.
	if !s.acceptIncomingEnabled || (s.client && id%2 != 0) || (!s.client && id%2 == 0) || id == 0 {
		s.enqueueCtrl(makeHeader(typeWindowUpdate, flagRST, id, 0))
		return nil, false
	}
	s.streamMu.Lock()
	if s.closed.Load() {
		s.streamMu.Unlock()
		return nil, false
	}
	if _, exists := s.streams[id]; exists {
		s.streamMu.Unlock()
		s.enqueueCtrl(makeHeader(typeWindowUpdate, flagRST, id, 0))
		return nil, false
	}
	st := newStream(s, id, true)
	s.streams[id] = st
	s.streamMu.Unlock()

	select {
	case s.acceptCh <- st:
		return st, true
	default:
		s.removeStream(id)
		s.enqueueCtrl(makeHeader(typeWindowUpdate, flagRST, id, 0))
		return nil, false
	}
}

func (s *Session) handleWindowUpdate(hdr header) {
	flags := hdr.flags()
	id := hdr.streamID()
	delta := hdr.length()

	var st *Stream
	if flags&flagSYN != 0 {
		var ok bool
		st, ok = s.acceptIncoming(id)
		if !ok {
			return
		}
	} else {
		s.streamMu.Lock()
		st = s.streams[id]
		s.streamMu.Unlock()
		if st == nil {
			if flags&(flagFIN|flagRST) == 0 {
				s.enqueueCtrl(makeHeader(typeWindowUpdate, flagRST, id, 0))
			}
			return
		}
	}
	if delta > 0 {
		st.addSendWindow(delta)
	}
	st.processFlags(flags)
}

func (s *Session) handleData(hdr header) error {
	flags := hdr.flags()
	id := hdr.streamID()
	length := hdr.length()

	if length > maxIncomingDataLen {
		s.closeWithProtoErr()
		return ErrFrameTooLarge
	}

	var st *Stream
	if flags&flagSYN != 0 {
		var ok bool
		st, ok = s.acceptIncoming(id)
		if !ok {
			if length > 0 {
				_, err := io.CopyN(io.Discard, s.conn, int64(length))
				return err
			}
			return nil
		}
	} else {
		s.streamMu.Lock()
		st = s.streams[id]
		s.streamMu.Unlock()
		if st == nil {
			if length > 0 {
				if _, err := io.CopyN(io.Discard, s.conn, int64(length)); err != nil {
					return err
				}
			}
			if flags&(flagFIN|flagRST) == 0 {
				s.enqueueCtrl(makeHeader(typeWindowUpdate, flagRST, id, 0))
			}
			return nil
		}
	}

	if length > 0 {
		buf := pool.GetBuffer(int(length))
		if _, err := io.ReadFull(s.conn, buf); err != nil {
			pool.PutBuffer(buf)
			return err
		}
		ok := st.appendRecv(buf)
		pool.PutBuffer(buf)
		if !ok {
			s.enqueueCtrl(makeHeader(typeWindowUpdate, flagRST, id, 0))
			st.processFlags(flagRST)
			return nil
		}
	}
	st.processFlags(flags)
	return nil
}
