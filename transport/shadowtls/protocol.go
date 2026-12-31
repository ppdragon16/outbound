// Package shadowtls implements the ShadowTLS v2 and v3 client protocols.
//
// Ported from mihomo/transport/shadowtls (MIT, upstream project:
// github.com/ihciah/shadow-tls), adapted to this codebase's dependency
// set: metacubex/tls (session-id hook) -> refraction-networking/utls
// public ClientHello mutation API.
package shadowtls

import (
	"encoding/binary"
	"errors"
	"io"
)

const (
	tlsRandomSize    = 32
	tlsHeaderSize    = 5
	tlsSessionIDSize = 32

	clientHello = 1
	serverHello = 2

	alert           = 21
	handshake       = 22
	applicationData = 23

	serverRandomIndex    = tlsHeaderSize + 1 + 3 + 2
	sessionIDLengthIndex = tlsHeaderSize + 1 + 3 + 2 + tlsRandomSize
	tlsHMACHeaderSize    = tlsHeaderSize + hmacSize
	hmacSize             = 4
	v2HMACSize           = 8
	maxTLSPlaintext      = 16384
)

func readFrame(reader io.Reader) ([]byte, error) {
	var header [tlsHeaderSize]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(header[3:]))
	frame := make([]byte, tlsHeaderSize+length)
	copy(frame, header[:])
	if _, err := io.ReadFull(reader, frame[tlsHeaderSize:]); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return frame, nil
}

func isServerHelloSupportTLS13(frame []byte) bool {
	if len(frame) <= sessionIDLengthIndex || frame[0] != handshake || frame[tlsHeaderSize] != serverHello {
		return false
	}
	handshakeLen := int(frame[tlsHeaderSize+1])<<16 | int(frame[tlsHeaderSize+2])<<8 | int(frame[tlsHeaderSize+3])
	msgEnd := min(len(frame), tlsHeaderSize+4+handshakeLen)
	if msgEnd <= sessionIDLengthIndex {
		return false
	}
	offset := sessionIDLengthIndex
	sessionIDLength := int(frame[offset])
	offset++
	if offset+sessionIDLength+3+2 > msgEnd {
		return false
	}
	offset += sessionIDLength + 3
	extensionsLength := int(binary.BigEndian.Uint16(frame[offset:]))
	offset += 2
	if offset+extensionsLength > msgEnd {
		return false
	}
	extensions := frame[offset : offset+extensionsLength]
	for len(extensions) >= 4 {
		extensionType := binary.BigEndian.Uint16(extensions)
		extensionLength := int(binary.BigEndian.Uint16(extensions[2:]))
		extensions = extensions[4:]
		if extensionLength > len(extensions) {
			return false
		}
		if extensionType == 43 {
			return extensionLength == 2 && binary.BigEndian.Uint16(extensions[:2]) == 0x0304
		}
		extensions = extensions[extensionLength:]
	}
	return false
}
