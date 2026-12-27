package vless

import (
	"context"
	"fmt"
	"net"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/vless/encryption"
	"github.com/daeuniverse/outbound/protocol/vless/vision"
	"github.com/daeuniverse/outbound/protocol/vmess"
	"google.golang.org/protobuf/proto"
)

const (
	XRV = "xtls-rprx-vision"
)

func init() {
	protocol.Register("vless", NewDialer)
}

type Dialer struct {
	protocol.StatelessDialer
	proxyAddress string
	flow         string
	xudp         bool
	tcpMux       bool
	key          []byte
	addonsBytes  []byte
	encClient    *encryption.ClientInstance
}

func NewDialer(nextDialer netproxy.Dialer, header protocol.Header) (netproxy.Dialer, error) {
	id, err := Password2Key(header.Password)
	if err != nil {
		return nil, err
	}

	var flowStr string
	if header.Feature1 != nil {
		var ok bool
		flowStr, ok = header.Feature1.(string)
		if !ok {
			return nil, fmt.Errorf("Feature1 must be a string, got %T", header.Feature1)
		}
	}

	switch flowStr {
	case XRV:
	case "":
	default:
		return nil, fmt.Errorf("unsupported xtls flow type: %v", flowStr)
	}

	var encClient *encryption.ClientInstance
	if header.Feature2 != nil {
		encStr, ok := header.Feature2.(string)
		if !ok {
			return nil, fmt.Errorf("Feature2 (encryption) must be a string, got %T", header.Feature2)
		}
		if encStr != "" && encStr != "none" {
			if flowStr != "" {
				return nil, fmt.Errorf("vless encryption is incompatible with flow %v", flowStr)
			}
			encClient, err = encryption.NewClient(encStr)
			if err != nil {
				return nil, fmt.Errorf("parse vless encryption: %w", err)
			}
		}
	}

	var addonsBytes []byte
	if flowStr != "" {
		addonsBytes, err = proto.Marshal(&Addons{Flow: flowStr})
		if err != nil {
			return nil, fmt.Errorf("marshal vless addons: %w", err)
		}
	}

	return &Dialer{
		StatelessDialer: protocol.StatelessDialer{
			ParentDialer: nextDialer,
		},
		proxyAddress: header.ProxyAddress,
		flow:         flowStr,
		xudp:         flowStr == XRV,
		tcpMux:       header.Flags&protocol.Flags_VLess_TcpMux != 0,
		key:          id,
		addonsBytes:  addonsBytes,
		encClient:    encClient,
	}, nil
}

// handshakeEncryption applies the post-quantum encryption handshake to the
// freshly dialed proxy connection, before any VLESS protocol bytes are sent.
func (d *Dialer) handshakeEncryption(ctx context.Context, conn net.Conn) (net.Conn, error) {
	if d.encClient == nil {
		return conn, nil
	}
	encConn, err := d.encClient.HandshakeContext(ctx, conn)
	if err != nil {
		return nil, err
	}
	return encConn, nil
}

func (d *Dialer) dialVLESS(ctx context.Context, network, addr string, mux bool) (*Conn, error) {
	mdata, err := protocol.ParseMetadata(addr)
	if err != nil {
		return nil, err
	}
	mdata.IsClient = true

	conn, err := d.ParentDialer.DialContext(ctx, "tcp", d.proxyAddress)
	if err != nil {
		return nil, fmt.Errorf("dial proxy: %w", err)
	}

	encConn, err := d.handshakeEncryption(ctx, conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("vless encryption handshake: %w", err)
	}
	conn = encConn

	vConn, err := newConnContextWithAddons(ctx, conn, Metadata{
		Metadata: vmess.Metadata{
			Metadata: mdata,
			Network:  network,
		},
		Flow: d.flow,
		Mux:  mux,
	}, d.key, d.addonsBytes)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return vConn, nil
}

func (d *Dialer) DialContext(ctx context.Context, network string, addr string) (net.Conn, error) {
	switch network {
	case "tcp":
		vConn, err := d.dialVLESS(ctx, "tcp", addr, d.tcpMux)
		if err != nil {
			return nil, err
		}
		if d.flow == XRV {
			vc, err := vision.NewConn(vConn, d.key)
			if err != nil {
				_ = vConn.Close()
				return nil, err
			}
			return vc, nil
		}
		return &tcpConn{Conn: vConn}, nil
	case "udp":
		pc, err := d.ListenPacket(ctx, addr)
		if err != nil {
			return nil, err
		}
		if d.flow == XRV {
			return pc.(*vision.PacketConn), nil
		}
		return &netproxy.BindPacketConn{
			PacketConn: pc,
			Address:    netproxy.NewAddr("udp", addr),
		}, nil
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

func (d *Dialer) ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	vConn, err := d.dialVLESS(ctx, "udp", addr, d.xudp)
	if err != nil {
		return nil, err
	}
	if d.flow == XRV {
		pc, err := vision.NewPacketConn(vConn, d.key, "udp", addr)
		if err != nil {
			_ = vConn.Close()
			return nil, err
		}
		return pc, nil
	}
	return vConn, nil
}
