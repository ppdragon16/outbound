package uot

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
)

func TestUoTV2UnconnectedAndConnected(t *testing.T) {
	t.Run("unconnected", func(t *testing.T) {
		cConn, sConn := net.Pipe()
		defer cConn.Close()
		defer sConn.Close()

		c := NewConn(cConn, false, "")
		ap4 := netip.MustParseAddrPort("1.2.3.4:53")
		ap6 := netip.MustParseAddrPort("[2001:db8::5]:443")

		srvErr := make(chan error, 1)
		go func() {
			// Request: isConnect=0 + 0.0.0.0:0 (8 bytes)
			req := make([]byte, 8)
			if _, err := io.ReadFull(sConn, req); err != nil {
				srvErr <- err
				return
			}
			if req[0] != 0 || req[1] != socksATypIPv4 {
				srvErr <- io.ErrUnexpectedEOF
				return
			}
			// Echo IPv4 and IPv6 datagrams using AddrParser bytes
			for _, addrLen := range []int{7, 19} {
				hdr := make([]byte, addrLen+2)
				if _, err := io.ReadFull(sConn, hdr); err != nil {
					srvErr <- err
					return
				}
				plen := int(binary.BigEndian.Uint16(hdr[addrLen:]))
				body := make([]byte, plen)
				if _, err := io.ReadFull(sConn, body); err != nil {
					srvErr <- err
					return
				}
				if _, err := sConn.Write(append(hdr, body...)); err != nil {
					srvErr <- err
					return
				}
			}
			// Send an FQDN-addressed response (atypDomain = 0x02, "127.0.0.1" literal to avoid DNS)
			host := "127.0.0.1"
			fqdnFrame := []byte{atypDomain, byte(len(host))}
			fqdnFrame = append(fqdnFrame, host...)
			fqdnFrame = binary.BigEndian.AppendUint16(fqdnFrame, 9999)
			fqdnFrame = binary.BigEndian.AppendUint16(fqdnFrame, 2)
			fqdnFrame = append(fqdnFrame, "hi"...)
			if _, err := sConn.Write(fqdnFrame); err != nil {
				srvErr <- err
				return
			}
			// Oversized frame followed by small frame
			big := []byte{atypIPv4, 1, 2, 3, 4, 0, 53, 0, 32}
			big = append(big, make([]byte, 32)...)
			if _, err := sConn.Write(big); err != nil {
				srvErr <- err
				return
			}
			small := []byte{atypIPv4, 1, 2, 3, 4, 0, 53, 0, 2, 'o', 'k'}
			_, err := sConn.Write(small)
			srvErr <- err
		}()

		buf := make([]byte, 16)
		for _, tc := range []struct {
			ap  netip.AddrPort
			msg []byte
		}{{ap4, []byte("abc")}, {ap6, []byte("xyz")}} {
			if _, err := c.WriteToAddrPort(tc.msg, tc.ap); err != nil {
				t.Fatal(err)
			}
			n, gotAP, err := c.ReadFromAddrPort(buf)
			if err != nil {
				t.Fatal(err)
			}
			if gotAP != tc.ap || !bytes.Equal(buf[:n], tc.msg) {
				t.Fatalf("got (%v, %q), want (%v, %q)", gotAP, buf[:n], tc.ap, tc.msg)
			}
		}

		// Domain response
		n, gotAP, err := c.ReadFromAddrPort(buf)
		if err != nil || gotAP != netip.MustParseAddrPort("127.0.0.1:9999") || string(buf[:n]) != "hi" {
			t.Fatalf("fqdn read = (%d, %v, %q, %v)", n, gotAP, buf[:n], err)
		}

		// Oversized drain
		var dropped *netproxy.ErrDatagramDropped
		if _, _, err := c.ReadFromAddrPort(buf); !errors.As(err, &dropped) {
			t.Fatalf("expected ErrDatagramDropped, got %v", err)
		}
		n, gotAP, err = c.ReadFromAddrPort(buf)
		if err != nil || gotAP != ap4 || string(buf[:n]) != "ok" {
			t.Fatalf("post-drain read = (%d, %v, %q, %v)", n, gotAP, buf[:n], err)
		}
		if err := <-srvErr; err != nil {
			t.Fatal(err)
		}
	})

	t.Run("connected", func(t *testing.T) {
		cConn, sConn := net.Pipe()
		defer cConn.Close()
		defer sConn.Close()

		c := NewConn(cConn, true, "8.8.8.8:53")
		srvErr := make(chan error, 1)
		go func() {
			req := make([]byte, 8)
			if _, err := io.ReadFull(sConn, req); err != nil {
				srvErr <- err
				return
			}
			if req[0] != 1 || req[1] != socksATypIPv4 {
				srvErr <- io.ErrUnexpectedEOF
				return
			}
			// Two 2B-length-prefixed frames
			for range 2 {
				var lb [2]byte
				if _, err := io.ReadFull(sConn, lb[:]); err != nil {
					srvErr <- err
					return
				}
				body := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(sConn, body); err != nil {
					srvErr <- err
					return
				}
				if _, err := sConn.Write(append(lb[:], body...)); err != nil {
					srvErr <- err
					return
				}
			}
			srvErr <- nil
		}()

		buf := make([]byte, 16)
		for _, msg := range [][]byte{[]byte("one"), []byte("two")} {
			if _, err := c.Write(msg); err != nil {
				t.Fatal(err)
			}
			n, err := c.Read(buf)
			if err != nil || !bytes.Equal(buf[:n], msg) {
				t.Fatalf("got (%q, %v), want %q", buf[:n], err, msg)
			}
		}
		if err := <-srvErr; err != nil {
			t.Fatal(err)
		}
	})
}

func TestUoTV2SteadyStateAllocs(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	c := NewConn(cConn, false, "")
	ap := netip.MustParseAddrPort("1.1.1.1:53")
	payload := []byte("0123456789abcdef")

	// Drain server side in background
	go func() {
		buf := make([]byte, 128)
		for {
			if _, err := sConn.Read(buf); err != nil {
				return
			}
		}
	}()

	// Warm up (sends lazy request header once)
	if _, err := c.WriteToAddrPort(payload, ap); err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(50, func() {
		if _, err := c.WriteToAddrPort(payload, ap); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("steady-state WriteToAddrPort allocs = %v, want 0", allocs)
	}
}

func TestUoTV2UnresolvableFQDNDrainsPayload(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	c := NewConn(cConn, false, "")
	badHost := "nonexistent.invalid."
	payload := []byte("drop-me-cleanly")
	go func() {
		frame := []byte{atypDomain, byte(len(badHost))}
		frame = append(frame, badHost...)
		frame = binary.BigEndian.AppendUint16(frame, 5353)
		frame = binary.BigEndian.AppendUint16(frame, uint16(len(payload)))
		frame = append(frame, payload...)
		// Followed by a valid IPv4 frame to confirm stream alignment is preserved.
		frame = append(frame, atypIPv4, 1, 2, 3, 4, 0, 53, 0, 2, 'o', 'k')
		_, _ = sConn.Write(frame)
	}()

	buf := make([]byte, 64)
	var dropped *netproxy.ErrDatagramDropped
	if _, _, err := c.ReadFromAddrPort(buf); !errors.As(err, &dropped) {
		t.Fatalf("expected ErrDatagramDropped for unresolvable FQDN, got %v", err)
	}
	n, ap, err := c.ReadFromAddrPort(buf)
	if err != nil || ap != netip.MustParseAddrPort("1.2.3.4:53") || string(buf[:n]) != "ok" {
		t.Fatalf("subsequent frame mismatch: n=%d ap=%v data=%q err=%v", n, ap, buf[:n], err)
	}
}

func TestUoTConnectedReadSkipsDNS(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	c := NewConn(cConn, true, "nonexistent.invalid.:5353")
	go func() {
		_, _ = sConn.Write([]byte{0x00, 0x04, 'p', 'o', 'n', 'g'})
	}()
	buf := make([]byte, 16)
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "pong" {
		t.Fatalf("connected Read = (%q, %v), want (pong, nil)", buf[:n], err)
	}
	if c.readDestTried {
		t.Fatal("connected Read() must not attempt DNS resolution for c.dest")
	}
}
