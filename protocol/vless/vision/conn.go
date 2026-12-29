package vision

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/pool"

	"github.com/google/uuid"
	utls "github.com/refraction-networking/utls"

	"crypto/tls"

	"github.com/daeuniverse/outbound/netproxy"
)

// lenReader is the read-only view of a buffered byte source that Vision needs
// (both *bytes.Buffer and the utls fork's pooled BytesBuffer satisfy it).
type lenReader interface {
	Len() int
	Read(p []byte) (int, error)
}

var (
	_ io.Writer   = (*writeWrapper)(nil)
	_ io.Reader   = (*readWrapper)(nil)
	_ io.WriterTo = (*Conn)(nil)
)

type readWrapper struct {
	directRead bool
	vision     *Conn
}

func (r *readWrapper) Read(p []byte) (n int, err error) {
	if r.directRead {
		// logrus.Println("direct read")
		return r.vision.Conn.Read(p)
	}
	return r.vision.overlayConn.Read(p)
}

type writeWrapper struct {
	writeDirect bool
	vision      *Conn
}

func (w *writeWrapper) Write(p []byte) (int, error) {
	// logrus.Println("write wrapper", "w.writeDirect", w.writeDirect)
	if w.writeDirect {
		return w.vision.Conn.Write(p)
	}
	return w.vision.overlayConn.Write(p)
}

type Conn struct {
	net.Conn             // underlay conn (net.Conn/net.PacketConn)
	overlayConn net.Conn // (vless.Conn)
	userUUID    []byte

	tlsConn net.Conn
	// closeConn is the conn the vision wrapper actually owns: the terminal
	// TLS/REALITY conn handed to NewConn. c.Conn is only that conn's raw
	// socket (tlsConn.NetConn()), so a Close promoted from it skipped the uTLS
	// Close that recycles the pooled ClientHello and raw-input buffers — one
	// 512B-class and one 1KiB-class buffer leaked per Vision connection.
	closeConn net.Conn
	// bufferDrainer, when non-nil, safely drains the TLS conn's buffered
	// input/rawInput under its read lock instead of retaining raw pointers.
	bufferDrainer interface {
		DrainVisionReadBuffers(b []byte) (n int, done bool, err error)
	}
	input *bytes.Reader
	// rawInput is the underlay's buffered raw input. The utls fork exposes it
	// as a pooled BytesBuffer interface rather than *bytes.Buffer, so it is
	// kept as a small read-only interface: the unsafe *bytes.Buffer cast this
	// code used before reads the interface header as buffer fields and
	// desynchronizes the Vision direct-copy handoff on real traffic.
	rawInput lenReader

	needHandshake   bool
	packetsToFilter int
	isTLS           bool
	isTLS12orAbove  bool
	enableXTLS      bool
	// readBuffersUnsafe is set when this TLS implementation does not let us
	// reach the bytes it has already buffered. The peer chooses the direct
	// transition on its own, so the connection stays usable (handshake,
	// framed relay) until a direct command arrives; at that point the handoff
	// cannot be done safely and the read fails loudly instead of corrupting
	// the stream.
	readBuffersUnsafe          bool
	cipher                     uint16
	remainingServerHello       int
	readRemainingContent       int
	readRemainingPadding       int
	readFilterUUID             bool
	readLastCommand            byte
	writeFilterApplicationData bool
	writer                     writeWrapper
	reader                     readWrapper
	toWriteDirect              bool
	toReadDirect               bool
	writeBroken                bool
	writeErr                   error

	filterMu sync.Mutex // guards packetsToFilter, isTLS, isTLS12orAbove, enableXTLS, cipher, remainingServerHello
	muWrite  sync.Mutex
	muRead   sync.Mutex
}

func (vc *Conn) Read(b []byte) (int, error) {
	vc.muRead.Lock()
	defer vc.muRead.Unlock()
	if vc.toReadDirect {
		return vc.reader.Read(b)
	}
	return vc.read(b)
}

// CloseWrite half-closes the write side. In direct-copy mode the FIN goes
// straight to the underlay TCP socket; otherwise it is forwarded through the
// vless overlay conn.
// Close closes overlayConn (stopping e.g. vless.Conn's flushTimer and closing
// the wrapped TLS/REALITY conn so pooled buffers are released).
func (vc *Conn) Close() error {
	if vc.overlayConn != nil {
		return vc.overlayConn.Close()
	}
	if vc.closeConn != nil {
		return vc.closeConn.Close()
	}
	if vc.Conn != nil {
		return vc.Conn.Close()
	}
	return nil
}

func (vc *Conn) CloseWrite() error {
	vc.muWrite.Lock()
	defer vc.muWrite.Unlock()
	if vc.toWriteDirect {
		return netproxy.ForwardCloseWrite(vc.Conn)
	}
	if vc.overlayConn == nil {
		return nil
	}
	if cw, ok := vc.overlayConn.(netproxy.CloseWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (vc *Conn) readMode() (toDirect, directRead bool) {
	vc.muRead.Lock()
	toDirect = vc.toReadDirect
	directRead = vc.reader.directRead
	vc.muRead.Unlock()
	return toDirect, directRead
}

// WriteTo implements io.WriterTo.
func (vc *Conn) WriteTo(w io.Writer) (n int64, err error) {
	toDirect, directRead := vc.readMode()
	if !toDirect {
		b := pool.GetBuffer(4096)
		for {
			_n, rerr := vc.Read(b)
			if _n > 0 {
				nw, werr := w.Write(b[:_n])
				n += int64(nw)
				if werr != nil {
					pool.PutBuffer(b)
					return n, werr
				}
			}
			if rerr != nil {
				pool.PutBuffer(b)
				if errors.Is(rerr, io.EOF) {
					return n, nil
				}
				return n, rerr
			}
			toDirect, directRead = vc.readMode()
			if toDirect {
				pool.PutBuffer(b)
				break
			}
		}
	}
	if !directRead {
		// commandPaddingEnd: padding is finished while traffic stays on
		// overlayConn, so exit the 4 KiB loop and copy via CopyPooledOrSplice
		// (avoiding stdlib's unpooled 32 KiB io.Copy fallback).
		_n, err := netproxy.CopyPooledOrSplice(w, vc.overlayConn)
		n += _n
		return n, err
	}
	// directRead == true: delegate cleanly to vc.Conn without unsafe reflection
	// unwrapping so chained proxy or buffered/metered wrappers are never bypassed.
	// Safe wrappers (e.g. *netproxy.BufferedConn, *tls.FragmentConn) implement
	// io.WriterTo via CopyPooledOrSplice and still achieve Linux splice(2).
	_n, err := netproxy.CopyPooledOrSplice(w, vc.Conn)
	n += _n
	return n, err
}

func (vc *Conn) writeMode() (filterAppData, toDirect, broken bool, writeErr error) {
	vc.muWrite.Lock()
	filterAppData = vc.writeFilterApplicationData
	toDirect = vc.toWriteDirect
	broken = vc.writeBroken
	writeErr = vc.writeErr
	vc.muWrite.Unlock()
	return filterAppData, toDirect, broken, writeErr
}

// ReadFrom implements io.ReaderFrom so uploads can hit splice(2) once Vision
// transitions out of application-data filtering.
func (vc *Conn) ReadFrom(r io.Reader) (n int64, err error) {
	filterAppData, toDirect, broken, writeErr := vc.writeMode()
	if broken {
		return 0, writeErr
	}
	if filterAppData {
		b := pool.GetBuffer(32 << 10)
		for {
			nr, rerr := r.Read(b)
			if nr > 0 {
				nw, werr := vc.Write(b[:nr])
				n += int64(nw)
				if werr != nil {
					pool.PutBuffer(b)
					return n, werr
				}
				if nw != nr {
					pool.PutBuffer(b)
					return n, io.ErrShortWrite
				}
			}
			if rerr != nil {
				pool.PutBuffer(b)
				if errors.Is(rerr, io.EOF) {
					return n, nil
				}
				return n, rerr
			}
			filterAppData, toDirect, broken, writeErr = vc.writeMode()
			if broken {
				pool.PutBuffer(b)
				return n, writeErr
			}
			if !filterAppData {
				pool.PutBuffer(b)
				break
			}
		}
	}
	if !toDirect {
		_n, err := netproxy.CopyPooledOrSplice(vc.overlayConn, r)
		n += _n
		return n, err
	}
	_n, err := netproxy.CopyPooledOrSplice(vc.Conn, r)
	n += _n
	return n, err
}

func (vc *Conn) read(b []byte) (int, error) {
	// Iterate, never recurse: a frame whose payload is empty (a padding-only
	// continue frame, or the End command) used to call vc.read again, so a
	// peer that sent N such frames grew the goroutine stack N deep and could
	// crash the daemon. The loop consumes every such frame in one call.
	var headerScratch []byte
	for {
		if vc.readRemainingContent > 0 {
			n, err := vc.reader.Read(b[:min(len(b), vc.readRemainingContent)])
			vc.readRemainingContent -= n
			vc.FilterTLS(b[:n])
			return n, err
		}
		if vc.readRemainingPadding > 0 {
			dst := b
			if len(dst) == 0 {
				var discardScratch [256]byte
				dst = discardScratch[:]
			}
			noProgress := 0
			for vc.readRemainingPadding > 0 {
				n, err := vc.reader.Read(dst[:min(len(dst), vc.readRemainingPadding)])
				if n > 0 {
					vc.readRemainingPadding -= n
					noProgress = 0
				}
				if err != nil {
					return 0, err
				}
				if n == 0 {
					noProgress++
					if noProgress >= 100 {
						return 0, io.ErrNoProgress
					}
				}
			}
		}
		if vc.toReadDirect {
			return vc.reader.Read(b)
		}

		switch vc.readLastCommand {
		case commandPaddingContinue:
			need := PaddingHeaderLen - len(uuid.Nil)
			if vc.readFilterUUID {
				need = PaddingHeaderLen
			}
			// Reuse the caller's buffer when it is big enough, else a scratch
			// slice allocated once per read call (not once per frame).
			header := b[:min(len(b), need)]
			if len(header) < need {
				if headerScratch == nil {
					headerScratch = make([]byte, PaddingHeaderLen)
				}
				header = headerScratch[:need]
			}
			if _, err := io.ReadFull(&vc.reader, header); err != nil {
				return 0, err
			}
			if vc.readFilterUUID {
				vc.readFilterUUID = false
				if subtle.ConstantTimeCompare(vc.userUUID[:], header[:len(uuid.Nil)]) != 1 {
					id, e := uuid.FromBytes(header[:len(uuid.Nil)])
					return 0, fmt.Errorf("XTLS Vision server responded unknown UUID: %s: %w",
						id.String(), e)
				}
				header = header[len(uuid.Nil):]
			}
			vc.readRemainingPadding = int(binary.BigEndian.Uint16(header[3:]))
			vc.readRemainingContent = int(binary.BigEndian.Uint16(header[1:]))
			vc.readLastCommand = header[0]
			// A frame may carry only padding: loop instead of recursing.
		case commandPaddingEnd:
			vc.toReadDirect = true
		case commandPaddingDirect:
			if vc.readBuffersUnsafe {
				return 0, errors.New("XTLS Vision: server requested direct copy, but this TLS " +
					"implementation does not expose its buffered input (upgrade the utls fork); " +
					"refusing to corrupt the stream")
			}
			if vc.bufferDrainer != nil {
				n, done, err := vc.bufferDrainer.DrainVisionReadBuffers(b)
				if done {
					vc.bufferDrainer = nil
					vc.toReadDirect = true
					vc.reader.directRead = true
				}
				if err != nil {
					return n, err
				}
				if n > 0 || !done {
					return n, nil
				}
				return vc.reader.Read(b)
			}
			n := 0
			if vc.input != nil {
				if vc.input.Len() > 0 {
					_n, err := vc.input.Read(b)
					if err != nil {
						return 0, err
					}
					n += _n
				}
				if vc.input.Len() == 0 {
					vc.input = nil
				} else { // buffer is full
					return len(b), nil
				}
			}
			if vc.rawInput != nil {
				if vc.rawInput.Len() > 0 {
					_n, err := vc.rawInput.Read(b[n:])
					if err != nil {
						return n + _n, err
					}
					n += _n
				}
				if vc.rawInput.Len() == 0 {
					vc.rawInput = nil
				}
			}
			if vc.input == nil && vc.rawInput == nil {
				vc.toReadDirect = true
				vc.reader.directRead = true
			}
			if n > 0 {
				return n, nil
			}
			// Nothing buffered to hand back: continue with a direct read.
			return vc.reader.Read(b[n:])
		default:
			return 0, fmt.Errorf("XTLS Vision read unknown command: %d", vc.readLastCommand)
		}
	}
}

func (vc *Conn) Write(p []byte) (int, error) {
	vc.muWrite.Lock()
	defer vc.muWrite.Unlock()
	if vc.writeBroken {
		return 0, vc.writeErr
	}
	// logrus.Println("VISION CONN WRITE", hex.EncodeToString(p), "vc.writeFilterApplicationData", vc.writeFilterApplicationData)
	if vc.writeFilterApplicationData {
		err := vc.write(p)
		if err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return vc.writer.Write(p)
}

func (vc *Conn) write(p []byte) (err error) {
	if vc.writeBroken {
		return vc.writeErr
	}
	if vc.needHandshake {
		longPadding := len(p) == 0
		if len(p) != 0 {
			vc.FilterTLS(p)
			longPadding = vc.filterSnapshot().isTLS
		}
		if err = vc.writePadding(p, commandPaddingContinue, vc.userUUID, longPadding); err != nil {
			return err
		}
		vc.needHandshake = false
		var tlsVersion uint16
		if tlsConn, ok := vc.tlsConn.(*utls.Conn); ok {
			tlsVersion = tlsConn.ConnectionState().Version
		} else if tlsConn, ok := vc.tlsConn.(*tls.Conn); ok {
			tlsVersion = tlsConn.ConnectionState().Version
		} else if utlsConn, ok := vc.tlsConn.(*utls.UConn); ok {
			tlsVersion = utlsConn.ConnectionState().Version
		} else {
			panic("fixme")
		}
		vc.tlsConn = nil
		if tlsVersion != utls.VersionTLS13 {
			vc.writeBroken = true
			vc.writeErr = ErrNotTLS13
			return ErrNotTLS13
		}
		return nil
	}

	if vc.writeFilterApplicationData {
		isCompleteAppData := isCompleteAppDataRecords(p)
		p, p2 := ReshapeBytes(p)
		vc.FilterTLS(p)
		if p2 != nil {
			vc.FilterTLS(p2)
		}
		fs := vc.filterSnapshot()
		if !fs.isTLS {
			// disable XTLS
			if err = vc.writePadding(p, commandPaddingEnd, nil, false); err != nil {
				return err
			}
			vc.writeFilterApplicationData = false
			vc.stopFilter()
			if p2 != nil {
				if _, err = iout.WriteFull(&vc.writer, p2); err != nil {
					vc.writeBroken = true
					vc.writeErr = err
				}
			}
			return err
		}

		endCommand := commandPaddingEnd
		if fs.enableXTLS {
			endCommand = commandPaddingDirect
		}
		startsWithAppData := func(b []byte) bool {
			return len(b) >= 6 && bytes.Equal(b[:3], tlsApplicationDataStart)
		}
		finishEarlyForLegacyTLS := !fs.isTLS12orAbove && fs.packetsToFilter <= 1

		if p2 == nil {
			switch {
			case isCompleteAppData && startsWithAppData(p):
				err = vc.writePadding(p, endCommand, nil, true)
				if err == nil {
					vc.toWriteDirect = fs.enableXTLS
					vc.writeFilterApplicationData = false
					if vc.toWriteDirect {
						vc.writer.writeDirect = true
					}
				}
			case finishEarlyForLegacyTLS:
				err = vc.writePadding(p, commandPaddingEnd, nil, fs.isTLS)
				if err == nil {
					vc.writeFilterApplicationData = false
				}
			default:
				err = vc.writePadding(p, commandPaddingContinue, nil, fs.isTLS)
			}
		} else {
			switch {
			case isCompleteAppData && startsWithAppData(p):
				if err = vc.writePadding(p, commandPaddingContinue, nil, true); err != nil {
					return err
				}
				err = vc.writePadding(p2, endCommand, nil, startsWithAppData(p2))
				if err != nil {
					vc.writeBroken = true
					vc.writeErr = err
				} else {
					vc.toWriteDirect = fs.enableXTLS
					vc.writeFilterApplicationData = false
					if vc.toWriteDirect {
						vc.writer.writeDirect = true
					}
				}
			case finishEarlyForLegacyTLS:
				if err = vc.writePadding(p, commandPaddingEnd, nil, fs.isTLS); err != nil {
					return err
				}
				vc.writeFilterApplicationData = false
				if _, err = iout.WriteFull(&vc.writer, p2); err != nil {
					vc.writeBroken = true
					vc.writeErr = err
				}
			default:
				if err = vc.writePadding(p, commandPaddingContinue, nil, fs.isTLS); err != nil {
					return err
				}
				if err = vc.writePadding(p2, commandPaddingContinue, nil, fs.isTLS); err != nil {
					vc.writeBroken = true
					vc.writeErr = err
				}
			}
		}
		return err
	}
	_, err = vc.writer.Write(p)
	return err
}

func (vc *Conn) writePadding(p []byte, command byte, userUUID []byte, longPadding bool) error {
	written, err := writePaddingCount(&vc.writer, p, command, userUUID, longPadding)
	if err != nil && written > 0 {
		vc.writeBroken = true
		vc.writeErr = err
	}
	return err
}

// writePadding encodes one Vision frame ([UUID][command][contentLen][paddingLen][p][padding])
// and writes it to w in a single Write call. Invariant: one Vision frame must
// be emitted with one Write so the TLS transports below emit one TLS record per
// frame instead of iout.MultiWrite splitting frames <= 4096 bytes into three
// records. (Port of kdae 0fb28f7.)
func writePadding(w io.Writer, p []byte, command byte, userUUID []byte, longPadding bool) error {
	_, err := writePaddingCount(w, p, command, userUUID, longPadding)
	return err
}

func writePaddingCount(w io.Writer, p []byte, command byte, userUUID []byte, longPadding bool) (int, error) {
	// The Vision frame header encodes contentLen as uint16. Chunk any oversized
	// write into <= MaxUint16 frames so contentLen can never wrap on the wire.
	totalWritten := 0
	for len(p) > math.MaxUint16 {
		n, err := writePaddingFrame(w, p[:math.MaxUint16], commandPaddingContinue, userUUID, longPadding)
		totalWritten += n
		if err != nil {
			return totalWritten, err
		}
		userUUID = nil
		p = p[math.MaxUint16:]
	}
	n, err := writePaddingFrame(w, p, command, userUUID, longPadding)
	totalWritten += n
	return totalWritten, err
}

func writePaddingFrame(w io.Writer, p []byte, command byte, userUUID []byte, longPadding bool) (int, error) {
	contentLen := int32(len(p))
	var paddingLen int32
	if contentLen < 900 && longPadding {
		paddingLen = fastrand.Int31n(500) + 900 - contentLen
	} else {
		paddingLen = fastrand.Int31n(256)
	}
	prefixLen := len(userUUID) + 1 + 2 + 2
	totalLen := prefixLen + len(p) + int(paddingLen)

	frame := pool.GetBuffer(totalLen)
	defer pool.PutBuffer(frame)

	off := 0
	if len(userUUID) > 0 {
		off += copy(frame[off:], userUUID)
	}
	frame[off] = command
	off++
	binary.BigEndian.PutUint16(frame[off:], uint16(contentLen))
	off += 2
	binary.BigEndian.PutUint16(frame[off:], uint16(paddingLen))
	off += 2
	off += copy(frame[off:], p)
	if paddingLen > 0 {
		_, _ = fastrand.Read(frame[off:])
	}
	return iout.WriteFull(w, frame)
}

// isCompleteAppDataRecords reports whether b consists solely of one or more
// complete TLS ApplicationData (0x17 0x03 0x03) records. Invariant: Vision must
// never switch to Direct mode in the middle of a record.
// (Port of kdae 0fb28f7.)
func isCompleteAppDataRecords(b []byte) bool {
	if len(b) < 6 {
		return false
	}
	for len(b) > 0 {
		if len(b) < 5 || !bytes.Equal(b[:3], tlsApplicationDataStart) {
			return false
		}
		recordLen := int(binary.BigEndian.Uint16(b[3:5]))
		if recordLen == 0 || len(b)-5 < recordLen {
			return false
		}
		b = b[5+recordLen:]
	}
	return true
}

// filterSnapshot is a consistent view of the filter state for reporting.
type filterSnapshot struct {
	packetsToFilter int
	isTLS           bool
	isTLS12orAbove  bool
	enableXTLS      bool
}

// filterSnapshot returns a consistent view of the filter state for reporting.
func (vc *Conn) filterSnapshot() filterSnapshot {
	vc.filterMu.Lock()
	defer vc.filterMu.Unlock()
	return filterSnapshot{
		packetsToFilter: vc.packetsToFilter,
		isTLS:           vc.isTLS,
		isTLS12orAbove:  vc.isTLS12orAbove,
		enableXTLS:      vc.enableXTLS,
	}
}

func (vc *Conn) stopFilter() {
	vc.filterMu.Lock()
	vc.packetsToFilter = 0
	vc.filterMu.Unlock()
}
