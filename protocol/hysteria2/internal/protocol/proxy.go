package protocol

import (
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"unsafe"

	"github.com/daeuniverse/outbound/pkg/oops"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/quic-go/quicvarint"
)

const (
	FrameTypeTCPRequest = 0x401

	// Max length values are for preventing DoS attacks

	MaxAddressLength = 2048
	MaxMessageLength = 2048
	MaxPaddingLength = 4096

	MaxUDPSize = 4096

	maxVarInt1 = 63
	maxVarInt2 = 16383
	maxVarInt4 = 1073741823
	maxVarInt8 = 4611686018427387903
)

// TCPRequest format:
// 0x401 (QUIC varint)
// Address length (QUIC varint)
// Address (bytes)
// Padding length (QUIC varint)
// Padding (bytes)

func ReadTCPRequest(r io.Reader) (string, error) {
	bReader := quicvarint.NewReader(r)
	addrLen, err := quicvarint.Read(bReader)
	if err != nil {
		return "", err
	}
	if addrLen == 0 || addrLen > MaxAddressLength {
		return "", oops.Tags("protocol error").New("invalid address length")
	}
	var addrBuf []byte
	if addrLen <= 256 {
		var stackBuf [256]byte
		addrBuf = stackBuf[:addrLen]
	} else {
		addrBuf = make([]byte, addrLen)
	}
	_, err = io.ReadFull(r, addrBuf)
	if err != nil {
		return "", err
	}
	paddingLen, err := quicvarint.Read(bReader)
	if err != nil {
		return "", err
	}
	if paddingLen > MaxPaddingLength {
		return "", oops.Tags("protocol error").New("invalid padding length")
	}
	if paddingLen > 0 {
		_, err = io.CopyN(io.Discard, r, int64(paddingLen))
		if err != nil {
			return "", err
		}
	}
	return string(addrBuf), nil
}

func WriteTCPRequest(w io.Writer, addr string) error {
	paddingLen := tcpRequestPadding.randomLen()
	addrLen := len(addr)
	sz := int(quicvarint.Len(FrameTypeTCPRequest)) +
		int(quicvarint.Len(uint64(addrLen))) + addrLen +
		int(quicvarint.Len(uint64(paddingLen))) + paddingLen
	buf := pool.GetBuffer(sz)
	defer pool.PutBuffer(buf)
	i := varintPut(buf, FrameTypeTCPRequest)
	i += varintPut(buf[i:], uint64(addrLen))
	i += copy(buf[i:], addr)
	i += varintPut(buf[i:], uint64(paddingLen))
	writeRandomBytes(buf[i : i+paddingLen])
	_, err := w.Write(buf)
	return err
}

// TCPResponse format:
// Status (byte, 0=ok, 1=error)
// Message length (QUIC varint)
// Message (bytes)
// Padding length (QUIC varint)
// Padding (bytes)

// readVarintCounted reads a QUIC varint byte-by-byte from r using a single
// caller-supplied scratch slice, incrementing *n for every byte read.
func readVarintCounted(r io.Reader, scratch []byte, n *int) (uint64, error) {
	b := scratch[:1]
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, err
	}
	*n++
	length := 1 << (b[0] >> 6)
	v := uint64(b[0] & 0x3f)
	if length == 1 {
		return v, nil
	}
	rest := scratch[:length-1]
	readN, err := io.ReadFull(r, rest)
	*n += readN
	if err != nil {
		return 0, err
	}
	for _, c := range rest {
		v = (v << 8) | uint64(c)
	}
	return v, nil
}

// ReadTCPResponseCounted reads a Hysteria2 TCP response and reports the exact
// number of bytes consumed from r (used to detect whether a timeout happened
// before any response byte arrived).
func ReadTCPResponseCounted(r io.Reader) (ok bool, msg string, consumed int, err error) {
	buf := pool.GetBuffer(1024)
	defer pool.PutBuffer(buf)

	if _, err = io.ReadFull(r, buf[:1]); err != nil {
		return false, "", consumed, err
	}
	consumed++
	status := buf[0]

	msgLen, err := readVarintCounted(r, buf[1:9], &consumed)
	if err != nil {
		return false, "", consumed, err
	}
	if msgLen > MaxMessageLength {
		return false, "", consumed, oops.Tags("protocol error").New("invalid message length")
	}
	if msgLen > 0 {
		var msgBuf []byte
		if int(msgLen) <= len(buf)-9 {
			msgBuf = buf[9 : 9+int(msgLen)]
		} else {
			msgBuf = make([]byte, msgLen)
		}
		rn, rerr := io.ReadFull(r, msgBuf)
		consumed += rn
		if rerr != nil {
			return false, "", consumed, rerr
		}
		msg = string(msgBuf)
	}

	paddingLen, err := readVarintCounted(r, buf[1:9], &consumed)
	if err != nil {
		return false, "", consumed, err
	}
	if paddingLen > MaxPaddingLength {
		return false, "", consumed, oops.Tags("protocol error").New("invalid padding length")
	}
	for rem := int(paddingLen); rem > 0; {
		chunk := min(rem, len(buf)-9)
		rn, rerr := io.ReadFull(r, buf[9:9+chunk])
		consumed += rn
		if rerr != nil {
			return false, "", consumed, rerr
		}
		rem -= rn
	}
	return status == 0, msg, consumed, nil
}

func ReadTCPResponse(r io.Reader) (bool, string, error) {
	ok, msg, _, err := ReadTCPResponseCounted(r)
	return ok, msg, err
}

func WriteTCPResponse(w io.Writer, ok bool, msg string) error {
	paddingLen := tcpResponsePadding.randomLen()
	msgLen := len(msg)
	sz := 1 + int(quicvarint.Len(uint64(msgLen))) + msgLen +
		int(quicvarint.Len(uint64(paddingLen))) + paddingLen
	buf := pool.GetBuffer(sz)
	defer pool.PutBuffer(buf)
	if ok {
		buf[0] = 0
	} else {
		buf[0] = 1
	}
	i := varintPut(buf[1:], uint64(msgLen))
	i += copy(buf[1+i:], msg)
	i += varintPut(buf[1+i:], uint64(paddingLen))
	writeRandomBytes(buf[1+i : 1+i+paddingLen])
	_, err := w.Write(buf)
	return err
}

// UDPMessage format:
// Session ID (uint32 BE)
// Packet ID (uint16 BE)
// Fragment ID (uint8)
// Fragment count (uint8)
// Address length (QUIC varint)
// Address (bytes)
// Data...

type UDPMessage struct {
	SessionID uint32 // 4
	PacketID  uint16 // 2
	FragID    uint8  // 1
	FragCount uint8  // 1
	AddrPort  netip.AddrPort
	Data      []byte
	// DataBuf holds the full-cap datagram buffer backing Data.
	// Set only for inbound messages (from quic-go's ReceiveDatagram);
	// nil for outbound.  Used by Defragger to release pooled buffers.
	DataBuf []byte
}

func (m UDPMessage) HeaderSize() int {
	lAddr := addrPortStrLen(m.AddrPort)
	return 4 + 2 + 1 + 1 + int(quicvarint.Len(uint64(lAddr))) + lAddr
}

func (m UDPMessage) Size() int {
	return m.HeaderSize() + len(m.Data)
}

// SerializeHeader encodes the UDPMessage header (without Data) into buf and
// returns the header length, or -1 if buf is too small.
func (m UDPMessage) SerializeHeader(buf []byte) int {
	var addrScratch [64]byte
	addrBytes := m.AddrPort.AppendTo(addrScratch[:0])
	lAddr := len(addrBytes)
	hdrLen := 8 + int(quicvarint.Len(uint64(lAddr))) + lAddr
	if len(buf) < hdrLen {
		return -1
	}
	binary.BigEndian.PutUint32(buf, m.SessionID)
	binary.BigEndian.PutUint16(buf[4:], m.PacketID)
	buf[6] = m.FragID
	buf[7] = m.FragCount
	i := varintPut(buf[8:], uint64(lAddr))
	i += copy(buf[8+i:], addrBytes)
	return 8 + i
}

func (m UDPMessage) Serialize(buf []byte) int {
	var addrScratch [64]byte
	addrBytes := m.AddrPort.AppendTo(addrScratch[:0])
	lAddr := len(addrBytes)
	total := 8 + int(quicvarint.Len(uint64(lAddr))) + lAddr + len(m.Data)
	if len(buf) < total {
		return -1
	}
	binary.BigEndian.PutUint32(buf, m.SessionID)
	binary.BigEndian.PutUint16(buf[4:], m.PacketID)
	buf[6] = m.FragID
	buf[7] = m.FragCount
	i := varintPut(buf[8:], uint64(lAddr))
	i += copy(buf[8+i:], addrBytes)
	i += copy(buf[8+i:], m.Data)
	return 8 + i
}

// addrPortStrLen returns the wire-format string length of an AddrPort.
// IPv4: "1.2.3.4:443", IPv6: "[::1]:443".
func addrPortStrLen(ap netip.AddrPort) int {
	addr := ap.Addr()
	if addr.Is4() {
		ip4 := addr.As4()
		return byteWidth(ip4[0]) + 1 + byteWidth(ip4[1]) + 1 +
			byteWidth(ip4[2]) + 1 + byteWidth(ip4[3]) + 1 +
			lenUint16(ap.Port())
	}
	var buf [64]byte
	return len(ap.AppendTo(buf[:0]))
}

// byteWidth returns the number of decimal digits in v.
func byteWidth(v byte) int {
	if v < 10 {
		return 1
	}
	if v < 100 {
		return 2
	}
	return 3
}

// lenUint16 returns the number of decimal digits needed to represent n.
func lenUint16(n uint16) int {
	switch {
	case n < 10:
		return 1
	case n < 100:
		return 2
	case n < 1000:
		return 3
	case n < 10000:
		return 4
	default:
		return 5
	}
}

// parseAddrPortBytes parses a wire-format address (IP:port or [IP]:port)
// directly from bytes into netip.AddrPort without intermediate string allocation.
func parseAddrPortBytes(b []byte) (netip.AddrPort, error) {
	if len(b) == 0 {
		return netip.AddrPort{}, fmt.Errorf("empty address")
	}
	if b[0] == '[' {
		// IPv6: [addr]:port
		closeBracket := -1
		for i := 1; i < len(b); i++ {
			if b[i] == ']' {
				closeBracket = i
				break
			}
		}
		if closeBracket < 0 || closeBracket+1 >= len(b) || b[closeBracket+1] != ':' {
			return netip.AddrPort{}, fmt.Errorf("malformed ipv6 address: %s", string(b))
		}
		addr, err := netip.ParseAddr(unsafe.String(&b[1], closeBracket-1))
		if err != nil {
			return netip.AddrPort{}, err
		}
		port, err := parseUint16(b[closeBracket+2:])
		if err != nil {
			return netip.AddrPort{}, err
		}
		return netip.AddrPortFrom(addr, port), nil
	}
	// IPv4: a.b.c.d:port — find last colon
	lastColon := -1
	for i, v := range slices.Backward(b) {
		if v == ':' {
			lastColon = i
			break
		}
	}
	if lastColon < 0 {
		return netip.AddrPort{}, fmt.Errorf("malformed ipv4 address: %s", string(b))
	}
	ipBytes := b[:lastColon]
	port, err := parseUint16(b[lastColon+1:])
	if err != nil {
		return netip.AddrPort{}, err
	}
	// Parse dotted-decimal IPv4
	var ip [4]byte
	start := 0
	for i := range 4 {
		end := start
		for end < len(ipBytes) && ipBytes[end] != '.' {
			end++
		}
		if end == start || (i < 3 && end == len(ipBytes)) || (i == 3 && end != len(ipBytes)) {
			return netip.AddrPort{}, fmt.Errorf("malformed ipv4 address: %s", string(b))
		}
		val, err := parseUint8(ipBytes[start:end])
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("invalid ipv4 octet: %s", string(ipBytes[start:end]))
		}
		ip[i] = val
		start = end + 1
	}
	return netip.AddrPortFrom(netip.AddrFrom4(ip), port), nil
}

func parseUint16(b []byte) (uint16, error) {
	if len(b) == 0 {
		return 0, fmt.Errorf("invalid port: empty")
	}
	var n uint32
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("invalid port: %s", string(b))
		}
		n = n*10 + uint32(c-'0')
		if n > 0xffff {
			return 0, fmt.Errorf("port out of range: %s", string(b))
		}
	}
	return uint16(n), nil
}

func parseUint8(b []byte) (byte, error) {
	if len(b) == 0 {
		return 0, fmt.Errorf("invalid number: empty")
	}
	var n uint32
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("invalid number: %s", string(b))
		}
		n = n*10 + uint32(c-'0')
		if n > 0xff {
			return 0, fmt.Errorf("number out of range: %s", string(b))
		}
	}
	return byte(n), nil
}

func ParseUDPMessage(msg []byte, m *UDPMessage) error {
	if len(msg) < 9 {
		return oops.Tags("protocol error").New("message too short")
	}
	m.SessionID = binary.BigEndian.Uint32(msg)
	m.PacketID = binary.BigEndian.Uint16(msg[4:])
	m.FragID = msg[6]
	m.FragCount = msg[7]

	lAddr, varintLen := varintParse(msg[8:])
	if varintLen < 0 || lAddr == 0 || lAddr > MaxMessageLength {
		return oops.Tags("protocol error").New("invalid address length")
	}

	addrStart := 8 + varintLen
	addrEnd := addrStart + int(lAddr)
	if len(msg) <= addrEnd {
		return oops.Tags("protocol error").New("invalid message length")
	}
	ap, err := parseAddrPortBytes(msg[addrStart:addrEnd])
	if err != nil {
		return oops.Tags("protocol error").Wrap(err)
	}
	m.AddrPort = ap
	m.Data = msg[addrEnd:]
	m.DataBuf = nil // caller must set
	return nil
}

// varintParse reads a QUIC varint from a byte slice.
// Returns (value, bytesRead) or (0, -1) if the buffer is too short.
func varintParse(b []byte) (uint64, int) {
	if len(b) < 1 {
		return 0, -1
	}
	switch b[0] >> 6 {
	case 0:
		return uint64(b[0]), 1
	case 1:
		if len(b) < 2 {
			return 0, -1
		}
		return uint64(b[0]&0x3f)<<8 | uint64(b[1]), 2
	case 2:
		if len(b) < 4 {
			return 0, -1
		}
		return uint64(b[0]&0x3f)<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3]), 4
	case 3:
		if len(b) < 8 {
			return 0, -1
		}
		return uint64(b[0]&0x3f)<<56 | uint64(b[1])<<48 | uint64(b[2])<<40 | uint64(b[3])<<32 |
			uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7]), 8
	}
	return 0, -1
}

// varintPut is like quicvarint.Append, but instead of appending to a slice,
// it writes to a fixed-size buffer. Returns the number of bytes written.
func varintPut(b []byte, i uint64) int {
	if i <= maxVarInt1 {
		b[0] = uint8(i)
		return 1
	}
	if i <= maxVarInt2 {
		b[0] = uint8(i>>8) | 0x40
		b[1] = uint8(i)
		return 2
	}
	if i <= maxVarInt4 {
		b[0] = uint8(i>>24) | 0x80
		b[1] = uint8(i >> 16)
		b[2] = uint8(i >> 8)
		b[3] = uint8(i)
		return 4
	}
	if i <= maxVarInt8 {
		b[0] = uint8(i>>56) | 0xc0
		b[1] = uint8(i >> 48)
		b[2] = uint8(i >> 40)
		b[3] = uint8(i >> 32)
		b[4] = uint8(i >> 24)
		b[5] = uint8(i >> 16)
		b[6] = uint8(i >> 8)
		b[7] = uint8(i)
		return 8
	}
	panic(fmt.Sprintf("%#x doesn't fit into 62 bits", i))
}
