package juicity

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"

	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
)

func ParseMetadataType(t byte) protocol.MetadataType {
	switch t {
	case 1:
		return protocol.MetadataTypeIPv4
	case 2:
		return protocol.MetadataTypeMsg
	case 3:
		return protocol.MetadataTypeDomain
	case 4:
		return protocol.MetadataTypeIPv6
	default:
		return protocol.MetadataTypeInvalid
	}
}

func MetadataTypeToByte(typ protocol.MetadataType) byte {
	switch typ {
	case protocol.MetadataTypeIPv4:
		return 1
	case protocol.MetadataTypeMsg:
		return 2
	case protocol.MetadataTypeDomain:
		return 3
	case protocol.MetadataTypeIPv6:
		return 4
	default:
		return 0
	}
}

func ParseNetwork(n byte) string {
	switch n {
	case 1:
		return "tcp"
	case 3:
		return "udp"
	default:
		return "invalid"
	}
}

func NetworkToByte(network string) byte {
	switch network {
	case "tcp":
		return 1
	case "udp":
		return 3
	default:
		return 0
	}
}

type Metadata struct {
	protocol.Metadata
	Network string
}

var (
	ErrInvalidMetadata = fmt.Errorf("invalid metadata")
)

func (m *Metadata) Len() int {
	switch m.Type {
	case protocol.MetadataTypeIPv4:
		return 3 + 4
	case protocol.MetadataTypeIPv6:
		return 3 + 16
	case protocol.MetadataTypeDomain:
		return 4 + len([]byte(m.Hostname))
	case protocol.MetadataTypeMsg:
		return 2
	default:
		return 0
	}
}

func (m *Metadata) PackTo(dst []byte) (n int) {
	dst[0] = MetadataTypeToByte(m.Type)
	switch m.Type {
	case protocol.MetadataTypeIPv4:
		if m.CachedAddr.IsValid() {
			ip4 := m.CachedAddr.As4()
			copy(dst[1:], ip4[:])
		} else {
			copy(dst[1:], net.ParseIP(m.Hostname).To4()[:4])
		}
		binary.BigEndian.PutUint16(dst[5:], m.Port)
		return 7
	case protocol.MetadataTypeIPv6:
		if m.CachedAddr.IsValid() {
			ip6 := m.CachedAddr.As16()
			copy(dst[1:], ip6[:])
		} else {
			copy(dst[1:], net.ParseIP(m.Hostname)[:16])
		}
		binary.BigEndian.PutUint16(dst[17:], m.Port)
		return 19
	case protocol.MetadataTypeDomain:
		domainLen := len(m.Hostname)
		dst[1] = byte(domainLen)
		copy(dst[2:], m.Hostname)
		binary.BigEndian.PutUint16(dst[2+domainLen:], m.Port)
		return 4 + domainLen
	case protocol.MetadataTypeMsg:
		dst[1] = byte(m.Cmd)
		return 2
	default:
		return 0
	}
}

// maxMetadataLen covers the longest legal Metadata encoding: 1B type + 1B
// domain length + 255B hostname + 2B port.
const maxMetadataLen = 4 + 255

func (m *Metadata) Unpack(r io.Reader) (n int, err error) {
	buf := pool.GetBuffer(maxMetadataLen)
	defer pool.PutBuffer(buf)
	return m.UnpackBuf(r, buf)
}

// UnpackBuf decodes Metadata from r using caller-provided scratch space buf
// (must have len >= maxMetadataLen) to avoid a per-packet pool round-trip.
func (m *Metadata) UnpackBuf(r io.Reader, buf []byte) (n int, err error) {
	if len(buf) < maxMetadataLen {
		return 0, fmt.Errorf("juicity: metadata scratch too small: %d < %d", len(buf), maxMetadataLen)
	}
	if _, err = io.ReadFull(r, buf[:2]); err != nil {
		return 0, err
	}
	m.Type = ParseMetadataType(buf[0])
	switch m.Type {
	case protocol.MetadataTypeIPv4:
		if _, err = io.ReadFull(r, buf[2:7]); err != nil {
			return 0, err
		}
		var ip4 [4]byte
		copy(ip4[:], buf[1:5])
		m.CachedAddr = netip.AddrFrom4(ip4)
		m.Port = binary.BigEndian.Uint16(buf[5:])
		return 7, nil
	case protocol.MetadataTypeIPv6:
		if _, err = io.ReadFull(r, buf[2:19]); err != nil {
			return 0, err
		}
		var ip6 [16]byte
		copy(ip6[:], buf[1:17])
		m.CachedAddr = netip.AddrFrom16(ip6)
		m.Port = binary.BigEndian.Uint16(buf[17:])
		return 19, nil
	case protocol.MetadataTypeDomain:
		if _, err = io.ReadFull(r, buf[2:4+int(buf[1])]); err != nil {
			return 0, err
		}
		// Cast the length to int before the arithmetic: as a byte
		// expression 2+buf[1] wraps mod 256 (255 -> 1) and panics.
		domainLen := int(buf[1])
		m.Hostname = string(buf[2 : 2+domainLen])
		m.Port = binary.BigEndian.Uint16(buf[2+domainLen:])
		return 4 + domainLen, nil
	case protocol.MetadataTypeMsg:
		m.Cmd = protocol.MetadataCmd(buf[1])
		return 2, nil
	default:
		return 0, fmt.Errorf("unexpected metadata type: %v", m.Type)
	}
}
