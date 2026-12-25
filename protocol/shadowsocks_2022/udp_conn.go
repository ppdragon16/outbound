package shadowsocks_2022

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/socks5"
	disk_bloom "github.com/mzz2017/disk-bloom"
	"lukechampine.com/blake3"
)

type UdpConn struct {
	net.Conn

	sessionID [8]byte
	packetID  atomic.Uint64

	cipherConf         *ciphers.CipherConf2022
	blockCipherEncrypt cipher.Block
	blockCipherDecrypt cipher.Block

	pskList        [][]byte
	identityHashes [][]byte
	cipherBlocks   []cipher.Block
	uPSK           []byte
	bloom          *disk_bloom.FilterGroup

	writeCipher       cipher.AEAD
	lastReadMu        sync.Mutex
	lastReadCipher    cipher.AEAD
	lastReadSessionID [8]byte
}

func NewUdpConn(conn net.Conn, conf *ciphers.CipherConf2022, blockCipherEncrypt cipher.Block, blockCipherDecrypt cipher.Block, pskList [][]byte, uPSK []byte, bloom *disk_bloom.FilterGroup) (*UdpConn, error) {
	u := &UdpConn{
		Conn:               conn,
		cipherConf:         conf,
		blockCipherEncrypt: blockCipherEncrypt,
		blockCipherDecrypt: blockCipherDecrypt,
		pskList:            pskList,
		identityHashes:     make([][]byte, len(pskList)-1),
		cipherBlocks:       make([]cipher.Block, len(pskList)-1),
		uPSK:               uPSK,
		bloom:              bloom,
	}

	for i := 0; i < len(pskList)-1; i++ {
		// 1. 提前计算 Identity Header 需要的 Hash
		h := blake3.Sum512(pskList[i+1])
		u.identityHashes[i] = h[:16]

		// 2. 提前创建 Block Cipher
		bc, err := conf.NewBlockCipher(pskList[i])
		if err != nil {
			return nil, err
		}
		u.cipherBlocks[i] = bc
	}

	fastrand.Read(u.sessionID[:])
	wc, err := CreateCipher(u.uPSK, u.sessionID[:], u.cipherConf)
	if err != nil {
		return nil, err
	}
	u.writeCipher = wc
	return u, nil
}

func ToAddrPort(addr net.Addr) (netip.AddrPort, error) {
	switch v := addr.(type) {
	case *net.UDPAddr:
		return v.AddrPort(), nil
	case *net.TCPAddr:
		return v.AddrPort(), nil
	default:
		return netip.ParseAddrPort(addr.String())
	}
}

func (c *UdpConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	ap, err := ToAddrPort(addr)
	if err != nil {
		return 0, err
	}
	return c.WriteToAddrPort(b, ap)
}

func (c *UdpConn) ReadFrom(b []byte) (n int, addr net.Addr, err error) {
	var ap netip.AddrPort
	n, ap, err = c.ReadFromAddrPort(b)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

func (c *UdpConn) WriteToAddrPort(b []byte, ap netip.AddrPort) (int, error) {
	addr := ap.Addr().Unmap()
	if !addr.IsValid() {
		return 0, errors.New("shadowsocks2022: invalid destination address")
	}
	// SeparateHeader_PreEnc(16) + SeparateHeader(16) + IdentityHeaders(BlockSize * (len-1))
	//  + Header(11) + Addr(max 19) + Payload + Tag
	maxTotal := 16 + 16 + aes.BlockSize*(len(c.pskList)-1) + 11 + 19 + len(b) + c.cipherConf.TagLen
	totalBuf := pool.GetBuffer(maxTotal)
	defer pool.PutBuffer(totalBuf)

	// Separate Header (16 bytes)
	separateHeader := totalBuf[:16]
	copy(separateHeader[:8], c.sessionID[:])
	binary.BigEndian.PutUint64(separateHeader[8:16], c.packetID.Add(1))

	buf := totalBuf[16:]
	// Encrpt Separate Header
	c.blockCipherEncrypt.Encrypt(buf[:16], separateHeader)

	// Identity Headers
	currPos := 16
	for i := 0; i < len(c.pskList)-1; i++ {
		subtle.XORBytes(buf[currPos:currPos+16], c.identityHashes[i], separateHeader)
		c.cipherBlocks[i].Encrypt(buf[currPos:currPos+16], buf[currPos:currPos+16])
		currPos += 16
	}

	// Message plaintext
	msgBuf := buf[currPos:]
	msgBuf[0] = HeaderTypeClientStream
	binary.BigEndian.PutUint64(msgBuf[1:9], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(msgBuf[9:11], 0) // No padding

	// Address info
	addrInfo := socks5.AddressInfo{IP: addr, Port: ap.Port()}
	if addr.Is4() {
		addrInfo.Type = socks5.AddressTypeIPv4
	} else {
		addrInfo.Type = socks5.AddressTypeIPv6
	}
	addrLen, err := socks5.WriteAddrInfoInplace(&addrInfo, msgBuf[11:])
	if err != nil {
		return 0, err
	}

	// Seal
	payloadOff := 11 + addrLen
	messageLen := payloadOff + copy(msgBuf[payloadOff:], b)
	c.writeCipher.Seal(msgBuf[:0], separateHeader[4:16], msgBuf[:messageLen], nil)

	packetLen := currPos + messageLen + c.cipherConf.TagLen
	n, err := c.Conn.Write(buf[:packetLen])
	if err != nil {
		return 0, err
	}
	if n < packetLen {
		return 0, io.ErrShortWrite
	}
	return len(b), nil
}

func (c *UdpConn) ReadFromAddrPort(b []byte) (int, netip.AddrPort, error) {
	// Fit caller payload + separate header(16) + fixed body(19) + max padding(900)
	// + max addr(259) + AEAD tag (minimum 2048B) and use the full pooled buffer
	// capacity so large padded/jumbo UDP packets are not truncated before AEAD.
	wireSize := min(max(len(b)+16+19+900+259+c.cipherConf.TagLen, 2048), 65535)
	wireBuf := pool.GetBuffer(wireSize)
	wireBuf = wireBuf[:min(cap(wireBuf), 65535)]
	defer pool.PutBuffer(wireBuf)

	n, err := c.Conn.Read(wireBuf)
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	if n < 16+c.cipherConf.TagLen {
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(errors.New("short packet"))
	}

	// Get SessionID from Separate Header
	c.blockCipherDecrypt.Decrypt(wireBuf[:16], wireBuf[:16])
	sessionID := wireBuf[:8]
	nonce := wireBuf[4:16]

	// Payload (AEAD): read cache under lastReadMu and only update it AFTER
	// AEAD authentication succeeds so spoofed packets cannot poison the cache
	// and concurrent reads cannot data-race on lastReadSessionID/lastReadCipher.
	var ciph cipher.AEAD
	var cacheHit bool
	c.lastReadMu.Lock()
	if c.lastReadCipher != nil && bytes.Equal(sessionID, c.lastReadSessionID[:]) {
		ciph = c.lastReadCipher
		cacheHit = true
	}
	c.lastReadMu.Unlock()
	if !cacheHit {
		ciph, err = CreateCipher(c.uPSK, sessionID, c.cipherConf)
		if err != nil {
			return 0, netip.AddrPort{}, netproxy.DatagramDropped(err)
		}
	}

	// Decrypt Message in-place
	decrypted, err := ciph.Open(wireBuf[16:16], nonce, wireBuf[16:n], nil)
	if err != nil {
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(err)
	}

	// Message header must contain at least type(1) + time(8) + paddingLen(2)
	if len(decrypted) < 19 {
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(errors.New("decrypted message too short"))
	}

	if decrypted[0] != HeaderTypeServerStream {
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(fmt.Errorf("unexpected header type: %d", decrypted[0]))
	}

	// Timestamp
	ts := binary.BigEndian.Uint64(decrypted[1:9])
	if !timestampInWindow(ts, time.Now()) {
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(protocol.ErrReplayAttack)
	}

	// SIP022 §3.2.2: verify the echoed 8-byte client_session_id binds this
	// server packet to our client session.
	if !bytes.Equal(decrypted[9:17], c.sessionID[:]) {
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(protocol.ErrFailAuth)
	}
	if !cacheHit {
		c.lastReadMu.Lock()
		copy(c.lastReadSessionID[:], sessionID)
		c.lastReadCipher = ciph
		c.lastReadMu.Unlock()
	}

	// Padding length follows client_session_id (bytes 17..19).
	offset := 19 + int(binary.BigEndian.Uint16(decrypted[17:19]))

	// ATYP + ADDR + PORT
	if len(decrypted) < offset+1 {
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(errors.New("malformed address field"))
	}

	atyp := socks5.AddressType(decrypted[offset])
	var ipAddr netip.Addr
	var addrFieldLen int

	switch atyp {
	case socks5.AddressTypeIPv4:
		if len(decrypted) < offset+7 {
			return 0, netip.AddrPort{}, netproxy.DatagramDropped(io.ErrUnexpectedEOF)
		}
		// Uses array pointer to avoid escape to heap
		ipAddr = netip.AddrFrom4(*(*[4]byte)(decrypted[offset+1 : offset+5]))
		addrFieldLen = 1 + 4 + 2
	case socks5.AddressTypeIPv6:
		if len(decrypted) < offset+19 {
			return 0, netip.AddrPort{}, netproxy.DatagramDropped(io.ErrUnexpectedEOF)
		}
		// Uses array pointer to avoid escape to heap
		ipAddr = netip.AddrFrom16(*(*[16]byte)(decrypted[offset+1 : offset+17]))
		addrFieldLen = 1 + 16 + 2
	default:
		return 0, netip.AddrPort{}, netproxy.DatagramDropped(fmt.Errorf("unsupported atyp: %v", atyp))
	}

	port := binary.BigEndian.Uint16(decrypted[offset+addrFieldLen-2 : offset+addrFieldLen])
	ap := netip.AddrPortFrom(ipAddr, port)

	// Payload
	dataOffset := offset + addrFieldLen
	payload := decrypted[dataOffset:]
	if len(b) < len(payload) {
		return 0, ap, netproxy.DatagramDropped(io.ErrShortBuffer)
	}

	return copy(b, payload), ap, nil
}
