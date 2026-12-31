package shadowsocks_2022

import (
	"context"
	"crypto/cipher"
	"fmt"
	"net"
	"strings"

	"github.com/daeuniverse/outbound/ciphers"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/socks5"
	"lukechampine.com/blake3"
)

func init() {
	protocol.Register("shadowsocks_2022", NewDialer)
}

type Dialer struct {
	protocol.StatelessDialer
	proxyAddress       string
	conf               *ciphers.CipherConf2022
	pskList            [][]byte
	uPSK               []byte
	blockCipherEncrypt cipher.Block
	blockCipherDecrypt cipher.Block
	udpCipher          cipher.AEAD
	identityHashes     [][16]byte
	eihBlocks          []cipher.Block
}

func NewDialer(parentDialer netproxy.Dialer, header protocol.Header) (netproxy.Dialer, error) {
	conf, ok := ciphers.Aead2022CiphersConf[header.Cipher]
	if !ok {
		return nil, fmt.Errorf("shadowsocks 2022: unsupported cipher %q", header.Cipher)
	}
	keyStrList := strings.Split(header.Password, ":")
	pskList := make([][]byte, len(keyStrList))
	for i, keyStr := range keyStrList {
		key, err := ciphers.ValidateBase64PSK(keyStr, conf.KeyLen)
		if err != nil {
			return nil, err
		}
		pskList[i] = key
	}
	// EIH is defined for AES ciphers. Chacha remains available for
	// single-PSK connections, but multi-PSK chacha has no interoperable
	// wire format, and its cipher conf has no NewBlockCipher at all, so
	// the calls below would nil-panic instead of failing cleanly.
	if len(pskList) > 1 && conf.NewBlockCipher == nil {
		return nil, fmt.Errorf("shadowsocks 2022: multi-PSK EIH requires an AES cipher")
	}
	uPSK := pskList[len(pskList)-1]
	var blockCipherEncrypt, blockCipherDecrypt cipher.Block
	var udpCipher cipher.AEAD
	var identityHashes [][16]byte
	var eihBlocks []cipher.Block
	if conf.NewBlockCipher != nil {
		var err error
		blockCipherEncrypt, err = conf.NewBlockCipher(pskList[0]) // iPSK0/uPSK
		if err != nil {
			return nil, err
		}
		blockCipherDecrypt, err = conf.NewBlockCipher(uPSK) // uPSK
		if err != nil {
			return nil, err
		}
		if len(pskList) > 1 {
			identityHashes = make([][16]byte, len(pskList)-1)
			eihBlocks = make([]cipher.Block, len(pskList)-1)
			for i := 0; i < len(pskList)-1; i++ {
				h := blake3.Sum512(pskList[i+1])
				copy(identityHashes[i][:], h[:16])
				bc, err := conf.NewBlockCipher(pskList[i])
				if err != nil {
					return nil, err
				}
				eihBlocks[i] = bc
			}
		}
	} else {
		uc, err := conf.NewUDPAEAD(uPSK)
		if err != nil {
			return nil, err
		}
		if uc == nil {
			return nil, fmt.Errorf("shadowsocks2022: missing UDP cipher constructor")
		}
		udpCipher = uc
	}
	return &Dialer{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: parentDialer,
		},
		proxyAddress:       header.ProxyAddress,
		conf:               conf,
		pskList:            pskList,
		uPSK:               uPSK,
		blockCipherEncrypt: blockCipherEncrypt,
		blockCipherDecrypt: blockCipherDecrypt,
		udpCipher:          udpCipher,
		identityHashes:     identityHashes,
		eihBlocks:          eihBlocks,
	}, nil
}

func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp":
		addrInfo, err := socks5.ParseAddressInfo(addr)
		if err != nil {
			return nil, err
		}
		// Shadowsocks transfer TCP traffic via TCP tunnel.
		conn, err := d.ParentDialer.DialContext(ctx, network, d.proxyAddress)
		if err != nil {
			return nil, err
		}
		return newTCPConn(conn, d.conf, d.pskList, d.uPSK, addrInfo, d.identityHashes), nil
	case "udp":
		conn, err := d.ListenPacket(ctx, d.proxyAddress)
		if err != nil {
			return nil, err
		}
		return &netproxy.BindPacketConn{
			PacketConn: conn,
			Address:    netproxy.NewAddr("udp", addr),
		}, nil
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func (d *Dialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	// Shadowsocks transfer UDP traffic via UDP tunnel.
	conn, err := d.ParentDialer.DialContext(ctx, "udp", d.proxyAddress)
	if err != nil {
		return nil, err
	}
	return newUdpConnWithPrecomputed(conn, d.conf, d.blockCipherEncrypt, d.blockCipherDecrypt, d.pskList, d.uPSK, d.udpCipher, d.identityHashes, d.eihBlocks)
}
