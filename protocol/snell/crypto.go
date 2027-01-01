package snell

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/daeuniverse/outbound/common/iout"
	"github.com/daeuniverse/outbound/pool"
	"golang.org/x/crypto/argon2"
)

const (
	Version4 = 4
	Version5 = 5
	Version6 = 6

	HeaderVersion   = 0x04
	HeaderPlainLen  = 7
	AEADTagLen      = 16
	HeaderCipherLen = HeaderPlainLen + AEADTagLen
	SaltLen         = 16
	NonceLen        = 12

	V4MaxPayload   = 0x3fff
	V6MaxPayload   = 0xffff
	MaxClientIDLen = 255
	V6MinPSKLen    = 12
	V6MaxPSKLen    = 255

	RequestVersion   = 0x01
	CommandPing      = 0x00
	CommandConnect   = 0x01
	CommandConnectV2 = 0x05
	CommandUDP       = 0x06

	ReplyTunnel = 0x00
	ReplyPong   = 0x01
	ReplyError  = 0x02

	UDPCommandForward = 0x01
	UDPAddrIPv4       = 0x04
	UDPAddrIPv6       = 0x06

	streamFlushThreshold = 64 << 10
	maxRetainedReadBuf   = 4 << 10
)

var (
	errZeroChunk       = errors.New("snell: zero chunk")
	errBadHeader       = errors.New("snell: invalid frame header")
	errUnexpectedPad   = errors.New("snell: unexpected padding in record")
	errPayloadTooLarge = errors.New("snell: payload exceeds maximum record size")
	errInvalidUDPAddr  = errors.New("snell: invalid UDP address")
	errInvalidUDPFrame = errors.New("snell: invalid UDP frame")
	errUnexpectedReply = errors.New("snell: unexpected reply opcode")
)

// V6Mode selects the Snell v6 record framing and traffic-shaping mode.
type V6Mode int

const (
	V6ModeDefault V6Mode = iota
	V6ModeUnshaped
	V6ModeUnsafeRaw
)

// ParseV6Mode parses a Snell v6 mode string. Empty string maps to V6ModeDefault.
func ParseV6Mode(name string) (V6Mode, error) {
	switch name {
	case "", "default":
		return V6ModeDefault, nil
	case "unshaped":
		return V6ModeUnshaped, nil
	case "unsafe-raw":
		return V6ModeUnsafeRaw, nil
	default:
		return 0, fmt.Errorf("snell: unknown v6 mode %q", name)
	}
}

func (m V6Mode) String() string {
	switch m {
	case V6ModeDefault:
		return "default"
	case V6ModeUnshaped:
		return "unshaped"
	case V6ModeUnsafeRaw:
		return "unsafe-raw"
	default:
		return fmt.Sprintf("mode(%d)", int(m))
	}
}

// ValidateV6PSK checks the PSK length constraints enforced by snell-server v6.
func ValidateV6PSK(psk []byte) error {
	if len(psk) < V6MinPSKLen || len(psk) > V6MaxPSKLen {
		return fmt.Errorf("snell: v6 psk length must be between %d and %d bytes", V6MinPSKLen, V6MaxPSKLen)
	}
	return nil
}

type recordReader interface {
	readRecord() ([]byte, error)
	release()
	releaseForReuse()
	releaseLargeBuf()
}

type recordWriter interface {
	writeStream(p []byte) error
	writePacket(p []byte) error
	writeZeroChunk() error
	maxPacketPayload() int
}

type readStage uint8

const (
	readStageIdle readStage = iota
	readStageSalt
	readStageHeader
	readStageBody
	readStageDiscardPad
)

type baseReader struct {
	upstream io.Reader
	ar       *iout.AdaptiveReader
	buf      []byte
	stage    readStage
	pos      int
}

func (b *baseReader) ensureAR() *iout.AdaptiveReader {
	if b.ar == nil {
		b.ar = iout.NewAdaptiveReader(b.upstream)
	}
	return b.ar
}

func (b *baseReader) release() {
	if b.ar != nil {
		b.ar.Release()
		b.ar = nil
	}
	releasePooledBuf(&b.buf)
	b.stage = readStageIdle
	b.pos = 0
}

func (b *baseReader) releaseForReuse() {
	releasePooledBuf(&b.buf)
	b.stage = readStageIdle
	b.pos = 0
	if b.ar != nil && b.ar.ReleaseIfEmpty() {
		b.ar = nil
	}
}

func (b *baseReader) releaseLargeBuf() {
	if b.stage == readStageBody {
		return
	}
	if cap(b.buf) > maxRetainedReadBuf {
		releasePooledBuf(&b.buf)
	}
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func readFullResumable(r io.Reader, dst []byte, progress *int, allowCleanEOF bool) error {
	for *progress < len(dst) {
		n, err := r.Read(dst[*progress:])
		*progress += n
		if err != nil {
			if *progress == len(dst) {
				return nil
			}
			if errors.Is(err, io.EOF) && (!allowCleanEOF || *progress > 0) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return nil
}

func deriveAEAD(psk, salt []byte) (cipher.AEAD, error) {
	key := argon2.IDKey(psk, salt, 3, 8, 1, 32)[:16]
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func incrementNonce(nonce *[NonceLen]byte) {
	for i := range nonce {
		nonce[i]++
		if nonce[i] != 0 {
			return
		}
	}
}

func putRecordHeader(dst []byte, paddingLen, payloadLen int) {
	dst[0] = HeaderVersion
	dst[1] = 0
	dst[2] = 0
	binary.BigEndian.PutUint16(dst[3:5], uint16(paddingLen))
	binary.BigEndian.PutUint16(dst[5:7], uint16(payloadLen))
}

func parseRecordHeader(hdr []byte, strict bool) (paddingLen, payloadLen int, err error) {
	if hdr[0] != HeaderVersion {
		return 0, 0, fmt.Errorf("%w: version %d", errBadHeader, hdr[0])
	}
	if strict && (hdr[1] != 0 || hdr[2] != 0) {
		return 0, 0, fmt.Errorf("%w: non-zero reserved bytes", errBadHeader)
	}
	return int(binary.BigEndian.Uint16(hdr[3:5])), int(binary.BigEndian.Uint16(hdr[5:7])), nil
}

// ensurePooledBuf guarantees *buf holds a pooled slice of at least need bytes.
// Callers must never reslice *buf itself; release it via releasePooledBuf.
func ensurePooledBuf(buf *[]byte, need int) []byte {
	if need <= cap(*buf) {
		return (*buf)[:need]
	}
	if *buf != nil {
		pool.PutBuffer(*buf)
	}
	b := pool.GetBuffer(need)
	*buf = b
	return b[:need]
}

func releasePooledBuf(buf *[]byte) {
	if *buf != nil {
		pool.PutBuffer(*buf)
		*buf = nil
	}
}
