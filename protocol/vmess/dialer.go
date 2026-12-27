package vmess

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"fmt"
	"net"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/google/uuid"
)

func init() {
	protocol.Register("vmess", NewDialer)
	protocol.Register("vmess+tls+grpc", NewDialer)
}

type Dialer struct {
	protocol.StatelessDialer
	proxyAddress      string
	metadata          protocol.Metadata
	key               []byte
	authIDBlock       cipher.Block
	featurePacketAddr bool
}

func NewDialer(nextDialer netproxy.Dialer, header protocol.Header) (netproxy.Dialer, error) {
	metadata := protocol.Metadata{
		IsClient: true,
	}
	cipher, _ := ParseCipherFromSecurity(Cipher(header.Cipher).ToSecurity())
	metadata.Cipher = string(cipher)

	// UUID mapping: a password that already is a UUID is used verbatim;
	// anything else is hashed to UUIDv5. Length alone is not a reliable test —
	// a 32-36 byte non-UUID password (e.g. a base64 secret) must be hashed,
	// not parsed and rejected.
	id, err := uuid.Parse(header.Password)
	if err != nil {
		id, err = uuid.Parse(common.StringToUUID5(header.Password))
		if err != nil {
			return nil, err
		}
	}

	cmdKey := NewID(id).CmdKey()
	var authKey [32]byte
	kdfInto(&authKey, cmdKey, []byte(KDFSaltConstAuthIDEncryptionKey))
	authIDBlock, _ := aes.NewCipher(authKey[:16])

	return &Dialer{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: nextDialer,
		},
		proxyAddress:      header.ProxyAddress,
		metadata:          metadata,
		key:               cmdKey,
		authIDBlock:       authIDBlock,
		featurePacketAddr: header.Flags&protocol.Flags_VMess_UsePacketAddr > 0,
	}, nil
}

func (d *Dialer) dialVMess(ctx context.Context, network, addr string) (*Conn, error) {
	mdata, err := protocol.ParseMetadata(addr)
	if err != nil {
		return nil, err
	}
	mdata.Cipher = d.metadata.Cipher
	mdata.IsClient = d.metadata.IsClient
	if d.featurePacketAddr && network == "udp" {
		mdata.Hostname = SeqPacketMagicAddress
		mdata.Type = protocol.MetadataTypeDomain
	}

	conn, err := d.ParentDialer.DialContext(ctx, "tcp", d.proxyAddress)
	if err != nil {
		return nil, fmt.Errorf("dial proxy: %w", err)
	}

	vConn, err := newConnWithAuthBlock(conn, Metadata{
		Metadata: mdata,
		Network:  network,
	}, addr, d.key, d.authIDBlock)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return vConn, nil
}

func (d *Dialer) DialContext(ctx context.Context, network string, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "udp":
		return d.dialVMess(ctx, network, addr)
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func (d *Dialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	return d.dialVMess(ctx, "udp", addr)
}
