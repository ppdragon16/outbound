package vless

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/vless/vision"
	"github.com/daeuniverse/outbound/protocol/vmess"
	"google.golang.org/protobuf/proto"
)

const testUUID = "b831381d-6324-4d53-ad4f-8cda48b30811"

type pipeParentDialer struct {
	serverConn chan net.Conn
}

func (p *pipeParentDialer) DialContext(_ context.Context, _, _ string) (net.Conn, error) {
	c, s := net.Pipe()
	p.serverConn <- s
	return c, nil
}
func (p *pipeParentDialer) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}
func (p *pipeParentDialer) Connect() error    { return nil }
func (p *pipeParentDialer) Disconnect() error { return nil }
func (p *pipeParentDialer) Alive() bool       { return true }

func TestVisionUDP443NormalizedInAddons(t *testing.T) {
	p := &pipeParentDialer{serverConn: make(chan net.Conn, 1)}
	d, err := NewDialer(p, protocol.Header{
		ProxyAddress: "127.0.0.1:443",
		Password:     testUUID,
		Feature1:     XRVUDP443,
	})
	if err != nil {
		t.Fatalf("NewDialer failed for %s: %v", XRVUDP443, err)
	}
	vd := d.(*Dialer)
	if vd.flow != XRV {
		t.Fatalf("flow = %q, want %q", vd.flow, XRV)
	}
	var addons Addons
	if err := proto.Unmarshal(vd.addonsBytes, &addons); err != nil {
		t.Fatal(err)
	}
	if addons.Flow != XRV {
		t.Fatalf("wire addons flow = %q, want %q", addons.Flow, XRV)
	}
}

func TestStandaloneXUDPMultiDest(t *testing.T) {
	p := &pipeParentDialer{serverConn: make(chan net.Conn, 1)}
	d, err := NewDialer(p, protocol.Header{
		ProxyAddress: "127.0.0.1:443",
		Password:     testUUID,
		Flags:        protocol.Flags_VLess_UseXUDP,
	})
	if err != nil {
		t.Fatal(err)
	}

	pc, err := d.ListenPacket(context.Background(), "1.1.1.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if _, ok := pc.(*vision.XUDPPacketConn); !ok {
		t.Fatalf("expected *vision.XUDPPacketConn, got %T", pc)
	}
	srv := <-p.serverConn
	defer srv.Close()

	ap1 := netip.MustParseAddrPort("1.1.1.1:53")
	ap2 := netip.MustParseAddrPort("[2001:db8::1]:5353")
	msg1 := []byte("q1")
	msg2 := []byte("q2-v6")

	srvErr := make(chan error, 1)
	go func() {
		// Read VLESS request header: ver(1) + uuid(16) + addonsLen(1) + cmd(1)
		hdr := make([]byte, 19)
		if _, err := io.ReadFull(srv, hdr); err != nil {
			srvErr <- err
			return
		}
		if hdr[18] != vmess.NetworkToByte("mux") {
			srvErr <- errors.New("expected CmdMux for standalone XUDP")
			return
		}
		// Read both XUDP packets and echo each back (send VLESS resp header
		// after draining the first coalesced write so net.Pipe never deadlocks).
		for i := range 2 {
			var lenBuf [2]byte
			if _, err := io.ReadFull(srv, lenBuf[:]); err != nil {
				srvErr <- err
				return
			}
			metaLen := int(binary.BigEndian.Uint16(lenBuf[:]))
			meta := make([]byte, metaLen)
			if _, err := io.ReadFull(srv, meta); err != nil {
				srvErr <- err
				return
			}
			if _, err := io.ReadFull(srv, lenBuf[:]); err != nil {
				srvErr <- err
				return
			}
			plen := int(binary.BigEndian.Uint16(lenBuf[:]))
			body := make([]byte, plen)
			if _, err := io.ReadFull(srv, body); err != nil {
				srvErr <- err
				return
			}
			// Build Keep frame (type=2, option=1) with the same address bytes (meta[4:])
			addrPart := meta[4:]
			frameLen := 4 + len(addrPart)
			resp := make([]byte, 2+frameLen+2+len(body))
			binary.BigEndian.PutUint16(resp[:2], uint16(frameLen))
			resp[4] = 2 // keep
			resp[5] = 1 // option: has data
			copy(resp[6:], addrPart)
			binary.BigEndian.PutUint16(resp[2+frameLen:], uint16(len(body)))
			copy(resp[2+frameLen+2:], body)
			if i == 0 {
				resp = append([]byte{0, 0}, resp...)
			}
			if _, err := srv.Write(resp); err != nil {
				srvErr <- err
				return
			}
		}
		srvErr <- nil
	}()

	xpc := pc.(*vision.XUDPPacketConn)
	buf := make([]byte, 64)
	for _, tc := range []struct {
		ap  netip.AddrPort
		msg []byte
	}{{ap1, msg1}, {ap2, msg2}} {
		if _, err := xpc.WriteToAddrPort(tc.msg, tc.ap); err != nil {
			t.Fatal(err)
		}
		n, gotAP, err := xpc.ReadFromAddrPort(buf)
		if err != nil {
			t.Fatal(err)
		}
		if gotAP != tc.ap || !bytes.Equal(buf[:n], tc.msg) {
			t.Fatalf("got (%v, %q), want (%v, %q)", gotAP, buf[:n], tc.ap, tc.msg)
		}
	}
	if err := <-srvErr; err != nil {
		t.Fatal(err)
	}
}

func TestPacketAddrMultiDestAndOversizedDrain(t *testing.T) {
	p := &pipeParentDialer{serverConn: make(chan net.Conn, 1)}
	d, err := NewDialer(p, protocol.Header{
		ProxyAddress: "127.0.0.1:443",
		Password:     testUUID,
		Flags:        protocol.Flags_VLess_UsePacketAddr,
	})
	if err != nil {
		t.Fatal(err)
	}
	pc, err := d.ListenPacket(context.Background(), "1.1.1.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	srv := <-p.serverConn
	defer srv.Close()

	ap4 := netip.MustParseAddrPort("8.8.4.4:53")
	ap6 := netip.MustParseAddrPort("[2001:db8::2]:443")

	srvErr := make(chan error, 1)
	go func() {
		// Header: ver(1)+uuid(16)+addonsLen(1)+cmd(1)+port(2)+atyp(1)+fqdnLen(1)+fqdn
		expectedHdrLen := 1 + 16 + 1 + 1 + 2 + 1 + 1 + len(vmess.SeqPacketMagicAddress)
		hdr := make([]byte, expectedHdrLen)
		if _, err := io.ReadFull(srv, hdr); err != nil {
			srvErr <- err
			return
		}
		if got := string(hdr[len(hdr)-len(vmess.SeqPacketMagicAddress):]); got != vmess.SeqPacketMagicAddress {
			srvErr <- errors.New("unexpected PacketAddr magic host: " + got)
			return
		}
		// Echo 2 valid frames + 1 oversized + 1 trailing frame (prefix first
		// response with VLESS response header after reading coalesced write).
		for i := range 2 {
			var lenBuf [2]byte
			if _, err := io.ReadFull(srv, lenBuf[:]); err != nil {
				srvErr <- err
				return
			}
			frame := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
			if _, err := io.ReadFull(srv, frame); err != nil {
				srvErr <- err
				return
			}
			resp := append(lenBuf[:], frame...)
			if i == 0 {
				resp = append([]byte{0, 0}, resp...)
			}
			if _, err := srv.Write(resp); err != nil {
				srvErr <- err
				return
			}
		}
		// Oversized frame (payload > 16B)
		big := make([]byte, 2+7+32)
		binary.BigEndian.PutUint16(big[:2], uint16(len(big)-2))
		vmess.PutPacketAddrFromAddrPort(big[2:9], ap4)
		if _, err := srv.Write(big); err != nil {
			srvErr <- err
			return
		}
		// Trailing small frame
		small := make([]byte, 2+7+2)
		binary.BigEndian.PutUint16(small[:2], uint16(len(small)-2))
		vmess.PutPacketAddrFromAddrPort(small[2:9], ap4)
		copy(small[9:], "ok")
		_, err := srv.Write(small)
		srvErr <- err
	}()

	vc := pc.(*Conn)
	buf := make([]byte, 16)
	for _, tc := range []struct {
		ap  netip.AddrPort
		msg []byte
	}{{ap4, []byte("v4")}, {ap6, []byte("v6-data")}} {
		if _, err := vc.WriteToAddrPort(tc.msg, tc.ap); err != nil {
			t.Fatal(err)
		}
		n, gotAP, err := vc.ReadFromAddrPort(buf)
		if err != nil {
			t.Fatal(err)
		}
		if gotAP != tc.ap || !bytes.Equal(buf[:n], tc.msg) {
			t.Fatalf("got (%v, %q), want (%v, %q)", gotAP, buf[:n], tc.ap, tc.msg)
		}
	}
	var dropped *netproxy.ErrDatagramDropped
	if _, _, err := vc.ReadFromAddrPort(buf); !errors.As(err, &dropped) {
		t.Fatalf("expected ErrDatagramDropped on oversized frame, got %v", err)
	}
	n, gotAP, err := vc.ReadFromAddrPort(buf)
	if err != nil || gotAP != ap4 || string(buf[:n]) != "ok" {
		t.Fatalf("post-drain read = (%d, %v, %q, %v), want (2, %v, ok, nil)", n, gotAP, buf[:n], err, ap4)
	}
	if err := <-srvErr; err != nil {
		t.Fatal(err)
	}
}

func TestPacketAddrAndXUDPSteadyStateAllocs(t *testing.T) {
	t.Run("packetaddr", func(t *testing.T) {
		p := &pipeParentDialer{serverConn: make(chan net.Conn, 1)}
		d, err := NewDialer(p, protocol.Header{
			ProxyAddress: "127.0.0.1:443",
			Password:     testUUID,
			Flags:        protocol.Flags_VLess_UsePacketAddr,
		})
		if err != nil {
			t.Fatal(err)
		}
		pc, err := d.ListenPacket(context.Background(), "1.1.1.1:53")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		srv := <-p.serverConn
		defer srv.Close()

		ap := netip.MustParseAddrPort("8.8.8.8:53")
		payload := []byte("0123456789abcdef")

		go func() {
			hdr := make([]byte, 1+16+1+1+2+1+1+len(vmess.SeqPacketMagicAddress))
			if _, err := io.ReadFull(srv, hdr); err != nil {
				return
			}
			first := true
			var lenBuf [2]byte
			frame := make([]byte, 256)
			for {
				if _, err := io.ReadFull(srv, lenBuf[:]); err != nil {
					return
				}
				flen := int(binary.BigEndian.Uint16(lenBuf[:]))
				if _, err := io.ReadFull(srv, frame[2:2+flen]); err != nil {
					return
				}
				copy(frame[:2], lenBuf[:])
				if first {
					first = false
					if _, err := srv.Write([]byte{0, 0}); err != nil {
						return
					}
				}
				if _, err := srv.Write(frame[:2+flen]); err != nil {
					return
				}
			}
		}()

		vc := pc.(*Conn)
		buf := make([]byte, 64)
		// Warm up header + AdaptiveReader allocation.
		if _, err := vc.WriteToAddrPort(payload, ap); err != nil {
			t.Fatal(err)
		}
		if _, _, err := vc.ReadFromAddrPort(buf); err != nil {
			t.Fatal(err)
		}
		allocs := testing.AllocsPerRun(50, func() {
			if _, err := vc.WriteToAddrPort(payload, ap); err != nil {
				t.Fatal(err)
			}
			if _, _, err := vc.ReadFromAddrPort(buf); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("packetaddr steady-state WriteTo+ReadFrom allocs = %v, want 0", allocs)
		}
	})

	t.Run("xudp", func(t *testing.T) {
		p := &pipeParentDialer{serverConn: make(chan net.Conn, 1)}
		d, err := NewDialer(p, protocol.Header{
			ProxyAddress: "127.0.0.1:443",
			Password:     testUUID,
			Flags:        protocol.Flags_VLess_UseXUDP,
		})
		if err != nil {
			t.Fatal(err)
		}
		pc, err := d.ListenPacket(context.Background(), "1.1.1.1:53")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		srv := <-p.serverConn
		defer srv.Close()

		ap := netip.MustParseAddrPort("1.1.1.1:53")
		payload := []byte("0123456789abcdef")

		go func() {
			hdr := make([]byte, 19)
			if _, err := io.ReadFull(srv, hdr); err != nil {
				return
			}
			first := true
			var lenBuf [2]byte
			meta := make([]byte, 64)
			body := make([]byte, 256)
			resp := make([]byte, 256)
			for {
				if _, err := io.ReadFull(srv, lenBuf[:]); err != nil {
					return
				}
				metaLen := int(binary.BigEndian.Uint16(lenBuf[:]))
				if _, err := io.ReadFull(srv, meta[:metaLen]); err != nil {
					return
				}
				if _, err := io.ReadFull(srv, lenBuf[:]); err != nil {
					return
				}
				plen := int(binary.BigEndian.Uint16(lenBuf[:]))
				if _, err := io.ReadFull(srv, body[:plen]); err != nil {
					return
				}
				addrPart := meta[4:metaLen]
				frameLen := 4 + len(addrPart)
				off := 0
				if first {
					first = false
					resp[0], resp[1] = 0, 0
					off = 2
				}
				binary.BigEndian.PutUint16(resp[off:off+2], uint16(frameLen))
				resp[off+2], resp[off+3], resp[off+4], resp[off+5] = 0, 0, 2, 1
				copy(resp[off+6:], addrPart)
				binary.BigEndian.PutUint16(resp[off+2+frameLen:], uint16(plen))
				copy(resp[off+2+frameLen+2:], body[:plen])
				if _, err := srv.Write(resp[:off+2+frameLen+2+plen]); err != nil {
					return
				}
			}
		}()

		xpc := pc.(*vision.XUDPPacketConn)
		buf := make([]byte, 64)
		if _, err := xpc.WriteToAddrPort(payload, ap); err != nil {
			t.Fatal(err)
		}
		if _, _, err := xpc.ReadFromAddrPort(buf); err != nil {
			t.Fatal(err)
		}
		allocs := testing.AllocsPerRun(50, func() {
			if _, err := xpc.WriteToAddrPort(payload, ap); err != nil {
				t.Fatal(err)
			}
			if _, _, err := xpc.ReadFromAddrPort(buf); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("xudp steady-state WriteTo+ReadFrom allocs = %v, want 0", allocs)
		}
	})
}

func TestXUDPListenPacketEmptyAddr(t *testing.T) {
	p := &pipeParentDialer{serverConn: make(chan net.Conn, 1)}
	d, err := NewDialer(p, protocol.Header{
		ProxyAddress: "127.0.0.1:443",
		Password:     testUUID,
		Flags:        protocol.Flags_VLess_UseXUDP,
	})
	if err != nil {
		t.Fatal(err)
	}
	pc, err := d.ListenPacket(context.Background(), "")
	if err != nil {
		t.Fatalf("ListenPacket empty addr with xudp failed: %v", err)
	}
	defer pc.Close()
	srv := <-p.serverConn
	defer srv.Close()

	srvErr := make(chan error, 1)
	go func() {
		// VLESS mux header: ver(1)+uuid(16)+addonsLen(1)+cmdMux(1) = 19 bytes.
		hdr := make([]byte, 19)
		if _, err := io.ReadFull(srv, hdr); err != nil {
			srvErr <- err
			return
		}
		if hdr[18] != 0x03 { // cmdMux
			srvErr <- errors.New("expected mux command byte")
			return
		}
		// Drain the XUDP frame written alongside the VLESS header on net.Pipe().
		buf := make([]byte, 64)
		if _, err := srv.Read(buf); err != nil {
			srvErr <- err
			return
		}
		srvErr <- nil
	}()
	xpc := pc.(*vision.XUDPPacketConn)
	if _, err := xpc.WriteToAddrPort([]byte("hi"), netip.MustParseAddrPort("1.1.1.1:53")); err != nil {
		t.Fatal(err)
	}
	if err := <-srvErr; err != nil {
		t.Fatal(err)
	}
}
