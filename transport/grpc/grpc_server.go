package grpc

import (
	"net"

	proto "github.com/daeuniverse/outbound/pkg/gun_proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/peer"
)

type ServerConn struct {
	gunConn
	localAddr net.Addr
	tun       proto.GunService_TunServer
}

func NewServerConn(tun proto.GunService_TunServer, localAddr net.Addr) *ServerConn {
	return &ServerConn{
		gunConn:   makeGunConn(tun, nil),
		localAddr: localAddr,
		tun:       tun,
	}
}

func (c *ServerConn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *ServerConn) RemoteAddr() net.Addr {
	p, ok := peer.FromContext(c.tun.Context())
	if !ok || p == nil {
		return nil
	}
	return p.Addr
}

type Server struct {
	*grpc.Server
	proto.UnimplementedGunServiceServer
	LocalAddr  net.Addr
	HandleConn func(conn net.Conn) error
}

func (g Server) Tun(tun proto.GunService_TunServer) error {
	if err := g.HandleConn(NewServerConn(tun, g.LocalAddr)); err != nil {
		return err
	}
	return nil
}

func (g Server) TunDatagram(datagramServer proto.GunService_TunDatagramServer) error {
	return nil
}
