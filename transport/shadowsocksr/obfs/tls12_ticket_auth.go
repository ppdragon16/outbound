package obfs

import (
	"bytes"
	"crypto/hmac"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/common"
	rand "github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/transport/shadowsocksr/proto"
)

func init() {
	register("tls1.2_ticket_auth", &constructor{
		New:      newTLS12TicketAuth,
		Overhead: 5,
	})
	register("tls1.2_ticket_fastauth", &constructor{
		New:      newTLS12TicketFastAuth,
		Overhead: 5,
	})
}

type tlsAuthData struct {
	localClientID [32]byte
}

// tls12TicketAuth tls1.2_ticket_auth Obfs encapsulate
type tls12TicketAuth struct {
	ServerInfo
	data            *tlsAuthData
	handshakeStatus atomic.Int32
	serverHelloDone atomic.Bool
	sendSaver       bytes.Buffer
	recvBuffer      bytes.Buffer
	fastAuth        bool
	encodeBuf       bytes.Buffer
	decodeBuf       bytes.Buffer
}

// newTLS12TicketAuth create a tlv1.2_ticket_auth object
func newTLS12TicketAuth() IObfs {
	return &tls12TicketAuth{}
}

// newTLS12TicketFastAuth create a tlv1.2_ticket_fastauth object
func newTLS12TicketFastAuth() IObfs {
	return &tls12TicketAuth{
		fastAuth: true,
	}
}

func (t *tls12TicketAuth) SetServerInfo(s *ServerInfo) {
	t.ServerInfo = *s
}

func (t *tls12TicketAuth) GetServerInfo() (s *ServerInfo) {
	return &t.ServerInfo
}

func (t *tls12TicketAuth) SetData(data interface{}) {
	if auth, ok := data.(*tlsAuthData); ok {
		t.data = auth
	}
}

func (t *tls12TicketAuth) GetData() interface{} {
	if t.data == nil {
		t.data = &tlsAuthData{}
		b := make([]byte, 32)

		rand.Read(b)
		copy(t.data.localClientID[:], b)
	}
	return t.data
}

func (t *tls12TicketAuth) getHost() string {
	host := t.Host
	if len(t.Param) > 0 {
		hosts := strings.Split(t.Param, ",")
		if len(hosts) > 0 {

			host = hosts[rand.Intn(len(hosts))]
			host = strings.TrimSpace(host)
		}
	}
	if len(host) > 0 && host[len(host)-1] >= byte('0') && host[len(host)-1] <= byte('9') && len(t.Param) == 0 {
		host = ""
	}
	return host
}

const maxTLS12ObfsChunk = 16384

func packData(buffer *bytes.Buffer, suffixData []byte) {
	var hdr [5]byte
	hdr[0], hdr[1], hdr[2] = 0x17, 0x03, 0x03
	for len(suffixData) > 0 {
		chunk := len(suffixData)
		if chunk > maxTLS12ObfsChunk {
			chunk = maxTLS12ObfsChunk
		}
		binary.BigEndian.PutUint16(hdr[3:5], uint16(chunk))
		buffer.Write(hdr[:])
		buffer.Write(suffixData[:chunk])
		suffixData = suffixData[chunk:]
	}
}

func (t *tls12TicketAuth) Encode(data []byte) ([]byte, error) {
	t.encodeBuf.Reset()
	status := t.handshakeStatus.Load()
	switch status {
	case 8:
		if len(data) < 1024 {
			d := []byte{0x17, 0x3, 0x3, 0, 0}
			binary.BigEndian.PutUint16(d[3:5], uint16(len(data)&0xFFFF))
			t.encodeBuf.Write(d)
			t.encodeBuf.Write(data)
			return t.encodeBuf.Bytes(), nil
		} else {
			start := 0
			var l int
			for len(data)-start > 2048 {
				l = rand.Intn(4096) + 100
				if l > len(data)-start {
					l = len(data) - start
				}
				packData(&t.encodeBuf, data[start:start+l])
				start += l
			}
			if len(data)-start > 0 {
				l = len(data) - start
				packData(&t.encodeBuf, data[start:start+l])
			}
			return t.encodeBuf.Bytes(), nil
		}
	case 1:
		if len(data) > 0 {
			if len(data) < 1024 {
				packData(&t.sendSaver, data)
			} else {
				start := 0
				var l int
				for len(data)-start > 2048 {
					l = rand.Intn(4096) + 100
					if l > len(data)-start {
						l = len(data) - start
					}
					packData(&t.encodeBuf, data[start:start+l])
					start += l
				}
				if len(data)-start > 0 {
					l = len(data) - start
					packData(&t.encodeBuf, data[start:start+l])
				}
				_, _ = io.Copy(&t.sendSaver, &t.encodeBuf)
			}
			return []byte{}, nil
		}
		hmacData := make([]byte, 43)
		handshakeFinish := []byte("\x14\x03\x03\x00\x01\x01\x16\x03\x03\x00\x20")
		copy(hmacData, handshakeFinish)
		rand.Read(hmacData[11:33])
		h := t.hmacSHA1(hmacData[:33])
		copy(hmacData[33:], h)
		t.encodeBuf.Write(hmacData)
		_, _ = io.Copy(&t.encodeBuf, &t.sendSaver)
		t.handshakeStatus.Store(8)
		return t.encodeBuf.Bytes(), nil
	case 0:
		tlsData0 := []byte("\x00\x1c\xc0\x2b\xc0\x2f\xcc\xa9\xcc\xa8\xcc\x14\xcc\x13\xc0\x0a\xc0\x14\xc0\x09\xc0\x13\x00\x9c\x00\x35\x00\x2f\x00\x0a\x01\x00")
		tlsData1 := []byte("\xff\x01\x00\x01\x00")
		tlsData2 := []byte("\x00\x17\x00\x00\x00\x23\x00\xd0")
		tlsData3 := []byte("\x00\x0d\x00\x16\x00\x14\x06\x01\x06\x03\x05\x01\x05\x03\x04\x01\x04\x03\x03\x01\x03\x03\x02\x01\x02\x03\x00\x05\x00\x05\x01\x00\x00\x00\x00\x00\x12\x00\x00\x75\x50\x00\x00\x00\x0b\x00\x02\x01\x00\x00\x0a\x00\x06\x00\x04\x00\x17\x00\x18\x00\x15\x00\x66\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")

		sni := t.sni(t.getHost())
		ticketLen := rand.Intn(164)*2 + 64
		totalLen := len(tlsData1) + len(sni) + len(tlsData2) + ticketLen + len(tlsData3)
		var tlsDataStack [2048]byte
		var tlsData []byte
		if totalLen <= len(tlsDataStack) {
			tlsData = tlsDataStack[:totalLen]
		} else {
			tlsData = make([]byte, totalLen)
		}
		tlsDataLen := 0
		copy(tlsData[0:], tlsData1)
		tlsDataLen += len(tlsData1)
		copy(tlsData[tlsDataLen:], sni)
		tlsDataLen += len(sni)
		copy(tlsData[tlsDataLen:], tlsData2)
		tlsDataLen += len(tlsData2)
		tlsData[tlsDataLen-1] = uint8(ticketLen & 0xff)
		tlsData[tlsDataLen-2] = uint8(ticketLen >> 8)
		//ticketLen := 208
		rand.Read(tlsData[tlsDataLen : tlsDataLen+ticketLen])
		tlsDataLen += ticketLen
		copy(tlsData[tlsDataLen:], tlsData3)
		tlsDataLen += len(tlsData3)

		length := 11 + 32 + 1 + 32 + len(tlsData0) + 2 + tlsDataLen
		encodedData := make([]byte, length)
		pdata := length - tlsDataLen
		l := tlsDataLen
		copy(encodedData[pdata:], tlsData[:tlsDataLen])
		encodedData[pdata-1] = uint8(tlsDataLen)
		encodedData[pdata-2] = uint8(tlsDataLen >> 8)
		pdata -= 2
		l += 2
		copy(encodedData[pdata-len(tlsData0):], tlsData0)
		pdata -= len(tlsData0)
		l += len(tlsData0)
		copy(encodedData[pdata-32:], t.data.localClientID[:])
		pdata -= 32
		l += 32
		encodedData[pdata-1] = 0x20
		pdata -= 1
		l += 1
		copy(encodedData[pdata-32:], t.packAuthData())
		pdata -= 32
		l += 32
		encodedData[pdata-1] = 0x3
		encodedData[pdata-2] = 0x3 // tls version
		pdata -= 2
		l += 2
		encodedData[pdata-1] = uint8(l)
		encodedData[pdata-2] = uint8(l >> 8)
		encodedData[pdata-3] = 0
		encodedData[pdata-4] = 1
		pdata -= 4
		l += 4
		encodedData[pdata-1] = uint8(l)
		encodedData[pdata-2] = uint8(l >> 8)
		pdata -= 2
		encodedData[pdata-1] = 0x1
		encodedData[pdata-2] = 0x3 // tls version
		pdata -= 2
		encodedData[pdata-1] = 0x16 // tls handshake
		packData(&t.sendSaver, data)
		t.handshakeStatus.Store(1)
		return encodedData, nil
	default:
		return nil, fmt.Errorf("unexpected handshake status: %d", status)
	}
}

func (t *tls12TicketAuth) decodeAppDataRecords() ([]byte, error) {
	for t.recvBuffer.Len() >= 5 {
		raw := t.recvBuffer.Bytes()
		if raw[0] != 0x17 || raw[1] != 0x03 || raw[2] != 0x03 {
			return nil, fmt.Errorf("%w: incorrect magic number: %v, 0x170303 is expected", proto.ErrTLS12TicketAuthIncorrectMagicNumber, raw[0:3])
		}
		size := int(binary.BigEndian.Uint16(raw[3:5]))
		if t.recvBuffer.Len() < 5+size {
			break
		}
		t.decodeBuf.Write(raw[5 : 5+size])
		t.recvBuffer.Next(5 + size)
	}
	return t.decodeBuf.Bytes(), nil
}

func (t *tls12TicketAuth) Decode(data []byte) (decodedData []byte, needSendBack bool, err error) {
	status := t.handshakeStatus.Load()
	if status == -1 {
		return data, false, nil
	}
	t.decodeBuf.Reset()
	if status == 8 || t.serverHelloDone.Load() {
		t.recvBuffer.Write(data)
		out, err := t.decodeAppDataRecords()
		return out, false, err
	}

	const maxServerHelloFlightLen = 64 << 10
	t.recvBuffer.Write(data)
	raw := t.recvBuffer.Bytes()
	if len(raw) > maxServerHelloFlightLen {
		t.recvBuffer.Reset()
		return nil, false, fmt.Errorf("%w: ServerHello flight exceeds %d bytes", proto.ErrTLS12TicketAuthIncorrectMagicNumber, maxServerHelloFlightLen)
	}

	// Parse the complete TLS ServerHello flight by record boundaries:
	//   ServerHello (0x16) [optional NewSessionTicket (0x16)] + ChangeCipherSpec (0x14) + Finished (0x16)
	// Leaving any coalesced ApplicationData (0x17) records intact in recvBuffer.
	off := 0
	seenCCS := false
	flightComplete := false
	for {
		if len(raw)-off < 5 {
			return nil, false, nil
		}
		recType := raw[off]
		if raw[off+1] != 0x03 || raw[off+2] > 0x03 {
			t.recvBuffer.Reset()
			return nil, false, fmt.Errorf("%w: unexpected TLS version in ServerHello flight: %v", proto.ErrTLS12TicketAuthIncorrectMagicNumber, raw[off:off+3])
		}
		recLen := int(binary.BigEndian.Uint16(raw[off+3 : off+5]))
		if off == 0 {
			if recType != 0x16 {
				t.recvBuffer.Reset()
				return nil, false, fmt.Errorf("%w: expected ServerHello record 0x16, got 0x%02x", proto.ErrTLS12TicketAuthIncorrectMagicNumber, recType)
			}
			if 5+recLen < 33+proto.ObfsHMACSHA1Len {
				t.recvBuffer.Reset()
				return nil, false, proto.ErrTLS12TicketAuthHMACError
			}
		} else if recType == 0x17 {
			// Minimal peer omitted CCS/Finished and jumped straight to
			// application data. Finish the handshake flight immediately without
			// waiting for the full 0x17 record body; decodeAppDataRecords
			// handles partial application-data records.
			flightComplete = true
			break
		}
		if len(raw)-off < 5+recLen {
			return nil, false, nil
		}
		if off == 0 {
			hash := t.hmacSHA1(raw[11 : 11+22])
			if !hmac.Equal(raw[33:33+proto.ObfsHMACSHA1Len], hash) {
				t.recvBuffer.Reset()
				return nil, false, proto.ErrTLS12TicketAuthHMACError
			}
		}
		switch recType {
		case 0x16:
			off += 5 + recLen
			if seenCCS {
				flightComplete = true
			}
		case 0x14:
			if seenCCS {
				t.recvBuffer.Reset()
				return nil, false, fmt.Errorf("%w: duplicate ChangeCipherSpec record", proto.ErrTLS12TicketAuthIncorrectMagicNumber)
			}
			seenCCS = true
			off += 5 + recLen
		case 0x17:
			// Minimal peer omitted CCS/Finished and jumped straight to application data.
			if off == 0 {
				t.recvBuffer.Reset()
				return nil, false, fmt.Errorf("%w: expected ServerHello record 0x16, got 0x17", proto.ErrTLS12TicketAuthIncorrectMagicNumber)
			}
			flightComplete = true
		default:
			t.recvBuffer.Reset()
			return nil, false, fmt.Errorf("%w: unexpected record type 0x%02x in ServerHello flight", proto.ErrTLS12TicketAuthIncorrectMagicNumber, recType)
		}
		if flightComplete {
			break
		}
	}

	t.serverHelloDone.Store(true)
	t.recvBuffer.Next(off)
	if t.recvBuffer.Len() > 0 {
		out, err := t.decodeAppDataRecords()
		if err != nil {
			return nil, false, err
		}
		return out, true, nil
	}
	return nil, true, nil
}

func (t *tls12TicketAuth) packAuthData() (outData []byte) {
	outSize := 32
	outData = make([]byte, outSize)

	now := time.Now().Unix()
	binary.BigEndian.PutUint32(outData[0:4], uint32(now))

	rand.Read(outData[4 : 4+18])

	hash := t.hmacSHA1(outData[:outSize-proto.ObfsHMACSHA1Len])
	copy(outData[outSize-proto.ObfsHMACSHA1Len:], hash)

	return
}

func (t *tls12TicketAuth) hmacSHA1(data []byte) []byte {
	key := make([]byte, len(t.Key)+32)
	copy(key, t.Key)
	copy(key[len(t.Key):], t.data.localClientID[:])

	sha1Data := common.HmacSHA1(key, data)
	return sha1Data[:proto.ObfsHMACSHA1Len]
}

func (t *tls12TicketAuth) sni(u string) []byte {
	bURL := []byte(u)
	length := len(bURL)
	ret := make([]byte, length+9)
	copy(ret[9:9+length], bURL)
	binary.BigEndian.PutUint16(ret[7:], uint16(length&0xFFFF))
	length += 3
	binary.BigEndian.PutUint16(ret[4:], uint16(length&0xFFFF))
	length += 2
	binary.BigEndian.PutUint16(ret[2:], uint16(length&0xFFFF))
	return ret
}
