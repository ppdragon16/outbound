package tuic

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/quic-go"
	"github.com/google/uuid"
)

type BufferedReader interface {
	io.Reader
	io.ByteReader
}

type BufferedWriter interface {
	io.Writer
	io.ByteWriter
}

type CommandType byte

const (
	AuthenticateType = CommandType(0x00)
	ConnectType      = CommandType(0x01)
	PacketType       = CommandType(0x02)
	DissociateType   = CommandType(0x03)
	HeartbeatType    = CommandType(0x04)
)

func (c CommandType) String() string {
	switch c {
	case AuthenticateType:
		return "Authenticate"
	case ConnectType:
		return "Connect"
	case PacketType:
		return "Packet"
	case DissociateType:
		return "Dissociate"
	case HeartbeatType:
		return "Heartbeat"
	default:
		return fmt.Sprintf("UnknowCommand: %#x", byte(c))
	}
}

func (c CommandType) BytesLen() int {
	return 1
}

type CommandHead struct {
	VER  byte
	TYPE CommandType
}

func NewCommandHead(TYPE CommandType, VER byte) *CommandHead {
	return &CommandHead{
		VER:  VER,
		TYPE: TYPE,
	}
}

func ReadCommandHead(reader BufferedReader) (c *CommandHead, err error) {
	var _c CommandHead
	_c.VER, err = reader.ReadByte()
	if err != nil {
		return nil, err
	}
	TYPE, err := reader.ReadByte()
	if err != nil {
		return nil, err
	}
	_c.TYPE = CommandType(TYPE)
	return &_c, nil
}

func (c CommandHead) WriteTo(writer BufferedWriter) (err error) {
	err = writer.WriteByte(c.VER)
	if err != nil {
		return
	}
	err = writer.WriteByte(byte(c.TYPE))
	if err != nil {
		return
	}
	return
}

func (c CommandHead) WriteToBytes(buf []byte) (n int) {
	buf[0] = c.VER
	buf[1] = byte(c.TYPE)
	return 2
}

func (c CommandHead) BytesLen() int {
	return 1 + c.TYPE.BytesLen()
}

type Authenticate struct {
	*CommandHead
	UUID  uuid.UUID
	TOKEN [32]byte
	VER   byte
}

func NewAuthenticate(UUID [16]byte, TOKEN [32]byte, VER byte) *Authenticate {
	return &Authenticate{
		CommandHead: NewCommandHead(AuthenticateType, VER),
		UUID:        UUID,
		TOKEN:       TOKEN,
		VER:         VER,
	}
}

func ReadAuthenticateWithHead(head *CommandHead, reader BufferedReader) (c *Authenticate, err error) {
	var _c Authenticate
	_c.CommandHead = head
	if _c.CommandHead.TYPE != AuthenticateType {
		return nil, fmt.Errorf("error command type: %s", _c.CommandHead.TYPE)
	}
	_, err = io.ReadFull(reader, _c.UUID[:])
	if err != nil {
		return nil, fmt.Errorf("read uuid: %w", err)
	}
	_, err = io.ReadFull(reader, _c.TOKEN[:])
	if err != nil {
		return nil, fmt.Errorf("read token: %w", err)
	}
	return &_c, nil
}

func ReadAuthenticate(reader BufferedReader) (c *Authenticate, err error) {
	head, err := ReadCommandHead(reader)
	if err != nil {
		return
	}
	return ReadAuthenticateWithHead(head, reader)
}

func GenToken(state quic.ConnectionState, uuid [16]byte, password string) (token [32]byte, err error) {
	var tokenBytes []byte
	tokenBytes, err = state.TLS.ExportKeyingMaterial(string(uuid[:]), []byte(password), 32)
	if err != nil {
		return
	}
	copy(token[:], tokenBytes)
	return
}

func (c Authenticate) WriteTo(writer BufferedWriter) (err error) {
	err = c.CommandHead.WriteTo(writer)
	if err != nil {
		return
	}
	_, err = writer.Write(c.UUID[:])
	if err != nil {
		return
	}
	_, err = writer.Write(c.TOKEN[:])
	if err != nil {
		return
	}
	return
}

func (c Authenticate) BytesLen() int {
	return c.CommandHead.BytesLen() + 16 + 32
}

type Connect struct {
	*CommandHead
	ADDR *Address
}

func NewConnect(ADDR *Address, VER byte) *Connect {
	return &Connect{
		CommandHead: NewCommandHead(ConnectType, VER),
		ADDR:        ADDR,
	}
}

func ReadConnectWithHead(head *CommandHead, reader BufferedReader) (c *Connect, err error) {
	var _c Connect
	_c.CommandHead = head
	if _c.CommandHead.TYPE != ConnectType {
		err = fmt.Errorf("error command type: %s", _c.CommandHead.TYPE)
		return nil, err
	}
	_c.ADDR, err = ReadAddress(reader)
	if err != nil {
		return nil, err
	}
	return &_c, nil
}

func ReadConnect(reader BufferedReader) (c *Connect, err error) {
	head, err := ReadCommandHead(reader)
	if err != nil {
		return
	}
	return ReadConnectWithHead(head, reader)
}

func (c Connect) WriteTo(writer BufferedWriter) (err error) {
	err = c.CommandHead.WriteTo(writer)
	if err != nil {
		return
	}
	err = c.ADDR.WriteTo(writer)
	if err != nil {
		return
	}
	return
}

func (c Connect) WriteToBytes(b []byte) (n int) {
	n += c.CommandHead.WriteToBytes(b)
	n += c.ADDR.WriteToBytes(b[2:])
	return n
}

func (c Connect) BytesLen() int {
	return c.CommandHead.BytesLen() + c.ADDR.BytesLen()
}

var packetPool = sync.Pool{
	New: func() any { return &Packet{} },
}

// getPacket retrieves a *Packet from the pool and resets its released flag.
func getPacket() *Packet {
	p := packetPool.Get().(*Packet)
	p.released = false
	return p
}

var addressPool = sync.Pool{
	New: func() any { return &Address{} },
}

// getAddress retrieves an *Address from the pool.
func getAddress() *Address {
	return addressPool.Get().(*Address)
}

type Packet struct {
	CommandHead
	ASSOC_ID   uint16
	PKT_ID     uint16
	FRAG_TOTAL uint8
	FRAG_ID    uint8
	SIZE       uint16
	ADDR       *Address
	DATA       []byte

	dataFromPool bool
	datagramBuf  []byte
	releaseBufFn func([]byte)
	released     bool
}

// releaseData returns DATA to the pool (or quic-go datagram pool) if owned; no-op otherwise.
func (p *Packet) releaseData() {
	if p == nil {
		return
	}
	if p.releaseBufFn != nil {
		buf := p.datagramBuf
		fn := p.releaseBufFn
		p.datagramBuf = nil
		p.releaseBufFn = nil
		p.DATA = nil
		fn(buf)
		return
	}
	if !p.dataFromPool {
		return
	}
	p.dataFromPool = false
	pool.PutBuffer(p.DATA)
	p.DATA = nil
}

// Release returns the Packet's DATA, Address, and the Packet itself to their
// respective pools. It is safe to call multiple times (idempotent).
func (p *Packet) Release() {
	if p == nil || p.released {
		return
	}
	p.released = true
	p.releaseData()
	if p.ADDR != nil {
		p.ADDR.reset()
		addressPool.Put(p.ADDR)
		p.ADDR = nil
	}
	p.CommandHead = CommandHead{}
	packetPool.Put(p)
}

func NewPacket(ASSOC_ID uint16, PKT_ID uint16, FRGA_TOTAL uint8, FRAG_ID uint8, SIZE uint16, ADDR *Address, DATA []byte, VER byte) *Packet {
	return &Packet{
		CommandHead: CommandHead{VER: VER, TYPE: PacketType},
		ASSOC_ID:    ASSOC_ID,
		PKT_ID:      PKT_ID,
		FRAG_ID:     FRAG_ID,
		FRAG_TOTAL:  FRGA_TOTAL,
		SIZE:        SIZE,
		ADDR:        ADDR,
		DATA:        DATA,
	}
}

func ReadPacketWithHead(head *CommandHead, reader BufferedReader) (c *Packet, err error) {
	if head.TYPE != PacketType {
		return nil, fmt.Errorf("error command type: %s", head.TYPE)
	}
	var hdr [8]byte
	if _, err = io.ReadFull(reader, hdr[:]); err != nil {
		return nil, err
	}
	assocID := binary.BigEndian.Uint16(hdr[0:2])
	pktID := binary.BigEndian.Uint16(hdr[2:4])
	fragTotal := hdr[4]
	fragID := hdr[5]
	size := binary.BigEndian.Uint16(hdr[6:8])

	addr, err := ReadAddress(reader)
	if err != nil {
		return nil, err
	}

	var data []byte
	if size > 0 {
		data = pool.GetBuffer(int(size))
		if _, err = io.ReadFull(reader, data); err != nil {
			pool.PutBuffer(data)
			if addr != nil {
				addr.reset()
				addressPool.Put(addr)
			}
			return nil, err
		}
	}

	p := getPacket()
	p.CommandHead = *head
	p.ASSOC_ID = assocID
	p.PKT_ID = pktID
	p.FRAG_TOTAL = fragTotal
	p.FRAG_ID = fragID
	p.SIZE = size
	p.ADDR = addr
	p.DATA = data
	p.dataFromPool = size > 0
	p.datagramBuf = nil
	p.releaseBufFn = nil
	return p, nil
}

func ReadPacket(reader BufferedReader) (c *Packet, err error) {
	head, err := ReadCommandHead(reader)
	if err != nil {
		return
	}
	return ReadPacketWithHead(head, reader)
}

func (c Packet) WriteTo(writer BufferedWriter) (err error) {
	buf := make([]byte, c.BytesLen())
	n := c.WriteToBytes(buf)
	_, err = writer.Write(buf[:n])
	return
}

// WriteToBytes serializes the Packet into a caller-provided buffer using
// direct binary.BigEndian writes, avoiding the per-field binary.Write
// reflection allocations of WriteTo. Buffer must be at least c.BytesLen().
func (c Packet) WriteToBytes(b []byte) (n int) {
	n += c.CommandHead.WriteToBytes(b)
	binary.BigEndian.PutUint16(b[n:], c.ASSOC_ID)
	n += 2
	binary.BigEndian.PutUint16(b[n:], c.PKT_ID)
	n += 2
	b[n] = c.FRAG_TOTAL
	n += 1
	b[n] = c.FRAG_ID
	n += 1
	binary.BigEndian.PutUint16(b[n:], c.SIZE)
	n += 2
	n += c.ADDR.WriteToBytes(b[n:])
	n += copy(b[n:], c.DATA)
	return n
}

func (c Packet) BytesLen() int {
	return c.CommandHead.BytesLen() + 8 + c.ADDR.BytesLen() + len(c.DATA)
}

var PacketOverHead = 29 // VER+TYPE(2) + fixed(8) + ADDR_IPv6(1+16+2) = 29

type Dissociate struct {
	*CommandHead
	ASSOC_ID uint16
}

func NewDissociate(ASSOC_ID uint16, VER byte) *Dissociate {
	return &Dissociate{
		CommandHead: NewCommandHead(DissociateType, VER),
		ASSOC_ID:    ASSOC_ID,
	}
}

func ReadDissociateWithHead(head *CommandHead, reader BufferedReader) (c *Dissociate, err error) {
	var _c Dissociate
	_c.CommandHead = head
	if _c.CommandHead.TYPE != DissociateType {
		err = fmt.Errorf("error command type: %s", _c.CommandHead.TYPE)
		return nil, err
	}
	err = binary.Read(reader, binary.BigEndian, &_c.ASSOC_ID)
	if err != nil {
		return nil, err
	}
	return &_c, nil
}

func ReadDissociate(reader BufferedReader) (c *Dissociate, err error) {
	head, err := ReadCommandHead(reader)
	if err != nil {
		return
	}
	return ReadDissociateWithHead(head, reader)
}

func (c Dissociate) WriteTo(writer BufferedWriter) (err error) {
	err = c.CommandHead.WriteTo(writer)
	if err != nil {
		return
	}
	err = binary.Write(writer, binary.BigEndian, c.ASSOC_ID)
	if err != nil {
		return
	}
	return
}

func (c Dissociate) BytesLen() int {
	return c.CommandHead.BytesLen() + 4
}

type Heartbeat struct {
	*CommandHead
}

func NewHeartbeat(VER byte) *Heartbeat {
	return &Heartbeat{
		CommandHead: NewCommandHead(HeartbeatType, VER),
	}
}

func ReadHeartbeatWithHead(head *CommandHead, reader BufferedReader) (c *Heartbeat, err error) {
	var _c Heartbeat
	_c.CommandHead = head
	if _c.CommandHead.TYPE != HeartbeatType {
		err = fmt.Errorf("error command type: %s", _c.CommandHead.TYPE)
		return nil, err
	}
	return &_c, nil
}

func ReadHeartbeat(reader BufferedReader) (c *Heartbeat, err error) {
	head, err := ReadCommandHead(reader)
	if err != nil {
		return
	}
	return ReadHeartbeatWithHead(head, reader)
}

// Addr types
const (
	AtypDomainName byte = 0
	AtypIPv4       byte = 1
	AtypIPv6       byte = 2
	AtypNone       byte = 255 // Address type None is used in Packet commands that is not the first fragment of a UDP packet.
)

type Address struct {
	TYPE byte
	ADDR []byte
	PORT uint16
	buf  [16]byte // inline storage for IPv4/IPv6 ADDR, avoids per-packet heap allocation
}

// reset clears the Address fields for reuse in the pool.
func (a *Address) reset() {
	a.TYPE = 0
	a.ADDR = nil
	a.PORT = 0
}

func NewAddress(metadata *protocol.Metadata) *Address {
	var addrType byte
	var addr []byte
	switch metadata.Type {
	case protocol.MetadataTypeIPv4:
		addrType = AtypIPv4
		if metadata.CachedAddr.IsValid() {
			ip4 := metadata.CachedAddr.As4()
			addr = ip4[:]
		} else {
			addr = net.ParseIP(metadata.Hostname).To4()
		}
	case protocol.MetadataTypeIPv6:
		addrType = AtypIPv6
		if metadata.CachedAddr.IsValid() {
			ip6 := metadata.CachedAddr.As16()
			addr = ip6[:]
		} else {
			addr = net.ParseIP(metadata.Hostname).To16()
		}
	case protocol.MetadataTypeDomain:
		addrType = AtypDomainName
		addr = make([]byte, len(metadata.Hostname)+1)
		addr[0] = byte(len(metadata.Hostname))
		copy(addr[1:], metadata.Hostname)
	}

	return &Address{
		TYPE: addrType,
		ADDR: addr,
		PORT: metadata.Port,
	}
}

func NewAddressNetAddr(addr net.Addr) (*Address, error) {
	if addr, ok := addr.(interface{ AddrPort() netip.AddrPort }); ok {
		if addrPort := addr.AddrPort(); addrPort.IsValid() { // sing's M.Socksaddr maybe return an invalid AddrPort if it's a DomainName
			return NewAddressAddrPort(addrPort), nil
		}
	}
	addrStr := addr.String()
	if addrPort, err := netip.ParseAddrPort(addrStr); err == nil {
		return NewAddressAddrPort(addrPort), nil
	}
	metadata, err := protocol.ParseMetadata(addrStr)
	if err != nil {
		return &Address{}, err
	}
	return NewAddress(&metadata), nil
}

func NewAddressAddrPort(addrPort netip.AddrPort) *Address {
	var addrType byte
	port := addrPort.Port()
	addr := addrPort.Addr().Unmap()
	if addr.Is4() {
		addrType = AtypIPv4
	} else {
		addrType = AtypIPv6
	}
	return &Address{
		TYPE: addrType,
		ADDR: addr.AsSlice(),
		PORT: port,
	}
}

func ReadAddress(reader BufferedReader) (c *Address, err error) {
	a := getAddress()
	a.TYPE, err = reader.ReadByte()
	if err != nil {
		addressPool.Put(a)
		return nil, err
	}
	switch a.TYPE {
	case AtypIPv4:
		a.ADDR = a.buf[:net.IPv4len]
		if _, err = io.ReadFull(reader, a.ADDR); err != nil {
			a.reset()
			addressPool.Put(a)
			return nil, err
		}
	case AtypIPv6:
		a.ADDR = a.buf[:net.IPv6len]
		if _, err = io.ReadFull(reader, a.ADDR); err != nil {
			a.reset()
			addressPool.Put(a)
			return nil, err
		}
	case AtypDomainName:
		var addrLen byte
		addrLen, err = reader.ReadByte()
		if err != nil {
			a.reset()
			addressPool.Put(a)
			return nil, err
		}
		a.ADDR = make([]byte, int(addrLen)+1)
		a.ADDR[0] = addrLen
		if _, err = io.ReadFull(reader, a.ADDR[1:]); err != nil {
			a.reset()
			addressPool.Put(a)
			return nil, err
		}
	case AtypNone:
		return a, nil
	default:
		a.reset()
		addressPool.Put(a)
		return nil, fmt.Errorf("tuic: unknown address type: %#x", a.TYPE)
	}
	var portBuf [2]byte
	if _, err = io.ReadFull(reader, portBuf[:]); err != nil {
		a.reset()
		addressPool.Put(a)
		return nil, err
	}
	a.PORT = binary.BigEndian.Uint16(portBuf[:])
	return a, nil
}

func (c Address) WriteTo(writer BufferedWriter) (err error) {
	err = writer.WriteByte(c.TYPE)
	if err != nil {
		return
	}
	if c.TYPE == AtypNone {
		return
	}
	_, err = writer.Write(c.ADDR[:])
	if err != nil {
		return
	}
	err = binary.Write(writer, binary.BigEndian, c.PORT)
	if err != nil {
		return
	}
	return
}

func (c Address) WriteToBytes(b []byte) (n int) {
	b[0] = c.TYPE
	if c.TYPE == AtypNone {
		return 1
	}
	n = copy(b[1:], c.ADDR)
	binary.BigEndian.PutUint16(b[1+n:], c.PORT)
	return 3 + n
}

func (c Address) String() string {
	switch c.TYPE {
	case AtypDomainName:
		return net.JoinHostPort(string(c.ADDR[1:]), strconv.Itoa(int(c.PORT)))
	default:
		addr, _ := netip.AddrFromSlice(c.ADDR)
		addrPort := netip.AddrPortFrom(addr, c.PORT)
		return addrPort.String()
	}
}

func (c Address) UDPAddr() *net.UDPAddr {
	return &net.UDPAddr{
		IP:   c.ADDR,
		Port: int(c.PORT),
		Zone: "",
	}
}

func (c Address) BytesLen() int {
	if c.TYPE == AtypNone {
		return 1
	}
	return 1 + len(c.ADDR) + 2
}

const (
	ProtocolError         = quic.ApplicationErrorCode(0xfffffff0)
	AuthenticationFailed  = quic.ApplicationErrorCode(0xfffffff1)
	AuthenticationTimeout = quic.ApplicationErrorCode(0xfffffff2)
	BadCommand            = quic.ApplicationErrorCode(0xfffffff3)
)
