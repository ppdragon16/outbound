package shadowtls

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
)

// User is a ShadowTLS authentication credential used by the in-process test server.
type User struct {
	Name     string
	Password string
}

func extractServerRandom(frame []byte) []byte {
	if len(frame) < serverRandomIndex+tlsRandomSize || frame[0] != handshake || frame[tlsHeaderSize] != serverHello {
		return nil
	}
	return append([]byte(nil), frame[serverRandomIndex:serverRandomIndex+tlsRandomSize]...)
}

func writeBuffers(writer io.Writer, buffers ...[]byte) error {
	netBuffers := net.Buffers(buffers)
	_, err := netBuffers.WriteTo(writer)
	return err
}

func verifyApplicationData(frame []byte, h hash.Hash, update bool) bool {
	var sum [sha1.Size]byte
	return verifyApplicationDataInto(frame, h, update, &sum)
}

func verifyClientHello(frame []byte, users []User) (*User, error) {
	const minLength = tlsHeaderSize + 1 + 3 + 2 + tlsRandomSize + 1 + tlsSessionIDSize
	const hmacIndex = sessionIDLengthIndex + 1 + tlsSessionIDSize - hmacSize
	if len(frame) < minLength {
		return nil, io.ErrUnexpectedEOF
	}
	if frame[0] != handshake || frame[tlsHeaderSize] != clientHello {
		return nil, errors.New("shadow-tls: unexpected ClientHello record")
	}
	if frame[sessionIDLengthIndex] != tlsSessionIDSize {
		return nil, errors.New("shadow-tls: unexpected session ID length")
	}
	for i := range users {
		user := &users[i]
		h := hmac.New(sha1.New, []byte(user.Password))
		_, _ = h.Write(frame[tlsHeaderSize:hmacIndex])
		_, _ = h.Write([]byte{0, 0, 0, 0})
		_, _ = h.Write(frame[hmacIndex+hmacSize:])
		var sum [sha1.Size]byte
		if hmac.Equal(frame[hmacIndex:hmacIndex+hmacSize], h.Sum(sum[:0])[:hmacSize]) {
			return user, nil
		}
	}
	return nil, errors.New("shadow-tls: ClientHello HMAC mismatch")
}

func copyByFrameUntilHMACMatches(conn, handshakeConn net.Conn, hmacVerify hash.Hash, hmacReset func()) ([]byte, error) {
	for {
		frame, err := readFrame(conn)
		if err != nil {
			return nil, fmt.Errorf("shadow-tls: read client record: %w", err)
		}
		if len(frame) > tlsHMACHeaderSize && frame[0] == applicationData {
			hmacReset()
			_, _ = hmacVerify.Write(frame[tlsHMACHeaderSize:])
			var sum [sha1.Size]byte
			hmacHash := hmacVerify.Sum(sum[:0])[:hmacSize]
			if hmac.Equal(hmacHash, frame[tlsHeaderSize:tlsHMACHeaderSize]) {
				hmacReset()
				_, _ = hmacVerify.Write(frame[tlsHMACHeaderSize:])
				_, _ = hmacVerify.Write(frame[tlsHeaderSize:tlsHMACHeaderSize])
				return append([]byte(nil), frame[tlsHMACHeaderSize:]...), nil
			}
		}
		if _, err = handshakeConn.Write(frame); err != nil {
			return nil, fmt.Errorf("shadow-tls: write client record: %w", err)
		}
	}
}

func copyByFrameWithModification(conn, handshakeConn net.Conn, password string, serverRandom []byte, hmacWrite hash.Hash) error {
	writeKey := kdf([]byte(password), serverRandom)
	for {
		frame, err := readFrame(conn)
		if err != nil {
			return fmt.Errorf("shadow-tls: read server record: %w", err)
		}
		if frame[0] != applicationData {
			if _, err = handshakeConn.Write(frame); err != nil {
				return fmt.Errorf("shadow-tls: write server record: %w", err)
			}
			continue
		}
		xorSlice(frame[tlsHeaderSize:], writeKey)
		_, _ = hmacWrite.Write(frame[tlsHeaderSize:])
		binary.BigEndian.PutUint16(frame[3:5], uint16(len(frame)-tlsHeaderSize+hmacSize))
		var sum [sha1.Size]byte
		hmacHash := hmacWrite.Sum(sum[:0])[:hmacSize]
		if err = writeBuffers(handshakeConn, frame[:tlsHeaderSize], hmacHash, frame[tlsHeaderSize:]); err != nil {
			return fmt.Errorf("shadow-tls: write modified server record: %w", err)
		}
	}
}
