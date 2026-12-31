package vless

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/vmess"
)

type memConn struct {
	r *bytes.Buffer
	w *bytes.Buffer
}

func (c *memConn) Read(p []byte) (int, error)         { return c.r.Read(p) }
func (c *memConn) Write(p []byte) (int, error)        { return c.w.Write(p) }
func (c *memConn) Close() error                       { return nil }
func (c *memConn) LocalAddr() net.Addr                { return nil }
func (c *memConn) RemoteAddr() net.Addr               { return nil }
func (c *memConn) SetDeadline(time.Time) error        { return nil }
func (c *memConn) SetReadDeadline(time.Time) error    { return nil }
func (c *memConn) SetWriteDeadline(time.Time) error   { return nil }

// TestNewConnXUDPSkipsLocalDNSResolution verifies XUDP (flow == XRV) does not
// perform local DNS resolution for the target hostname.
func TestNewConnXUDPSkipsLocalDNSResolution(t *testing.T) {
	mc := &memConn{r: bytes.NewBuffer(nil), w: bytes.NewBuffer(nil)}
	c, err := NewConn(mc, Metadata{
		Metadata: vmess.Metadata{
			Metadata: protocol.Metadata{
				IsClient: true,
				Type:     protocol.MetadataTypeDomain,
				Hostname: "nonexistent.invalid",
				Port:     53,
			},
			Network: "udp",
		},
		Flow: XRV,
	}, make([]byte, 16))
	if err != nil {
		t.Fatalf("NewConn for XUDP failed (attempted local DNS?): %v", err)
	}
	_ = c.Close()
}

// TestConnUDPReadRespectsFrameBoundary verifies non-XRV UDP Conn.Read reads
// exactly one length-prefixed datagram per call and drains oversized frames.
func TestConnUDPReadRespectsFrameBoundary(t *testing.T) {
	var wire bytes.Buffer
	// Response header: version=0, addonsLen=0
	wire.Write([]byte{0x00, 0x00})
	// Two back-to-back length-prefixed UDP packets.
	for _, pkt := range [][]byte{[]byte("pkt-one"), []byte("packet-two-longer")} {
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(len(pkt)))
		wire.Write(hdr[:])
		wire.Write(pkt)
	}

	mc := &memConn{r: &wire, w: bytes.NewBuffer(nil)}
	c, err := NewConn(mc, Metadata{
		Metadata: vmess.Metadata{
			Metadata: protocol.Metadata{
				IsClient: true,
				Type:     protocol.MetadataTypeIPv4,
				Hostname: "127.0.0.1",
				Port:     53,
			},
			Network: "udp",
		},
	}, make([]byte, 16))
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	defer c.Close()

	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "pkt-one" {
		t.Fatalf("first Read = (%q, %v), want (%q, nil)", buf[:n], err, "pkt-one")
	}

	// Undersized buffer drops the datagram cleanly and keeps stream aligned.
	n, err = c.Read(make([]byte, 4))
	if n != 0 || !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("short Read = (%d, %v), want (0, ErrShortBuffer)", n, err)
	}
	var dropped *netproxy.ErrDatagramDropped
	if !errors.As(err, &dropped) {
		t.Fatalf("short Read err = %v, want ErrDatagramDropped", err)
	}
	if _, err := c.Read(buf); !errors.Is(err, io.EOF) {
		t.Fatalf("trailing Read = %v, want io.EOF (oversized frame drained)", err)
	}
}

// TestConnOnceReadFailurePersists verifies that a failed ReadRespHeader does
// not allow subsequent Read calls to bypass the error and return raw bytes.
func TestConnOnceReadFailurePersists(t *testing.T) {
	// Invalid VLESS response version (1 != 0) followed by raw bytes.
	mc := &memConn{r: bytes.NewBuffer([]byte{0x01, 0x00, 'R', 'A', 'W'}), w: bytes.NewBuffer(nil)}
	c, err := NewConn(mc, Metadata{
		Metadata: vmess.Metadata{
			Metadata: protocol.Metadata{
				IsClient: true,
				Type:     protocol.MetadataTypeIPv4,
				Hostname: "127.0.0.1",
				Port:     443,
			},
			Network: "tcp",
		},
	}, make([]byte, 16))
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	defer c.Close()

	buf := make([]byte, 16)
	if _, err := c.Read(buf); err == nil {
		t.Fatal("first Read succeeded on bad response version, want error")
	}
	if n, err := c.Read(buf); err == nil || n != 0 {
		t.Fatalf("second Read = (%d, %v), want persistent error", n, err)
	}
}

// TestConnCloseStopsInitialFlushTimerNoRace verifies Close stops the 100ms
// initial flush timer cleanly without racing NewConn's return value.
func TestConnCloseStopsInitialFlushTimerNoRace(t *testing.T) {
	mc := &memConn{r: bytes.NewBuffer(nil), w: bytes.NewBuffer(nil)}
	c, err := NewConn(mc, Metadata{
		Metadata: vmess.Metadata{
			Metadata: protocol.Metadata{
				IsClient: true,
				Type:     protocol.MetadataTypeIPv4,
				Hostname: "127.0.0.1",
				Port:     443,
			},
			Network: "tcp",
		},
	}, make([]byte, 16))
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if mc.w.Len() != 0 {
		t.Fatalf("closed conn wrote %d bytes from stale flush timer", mc.w.Len())
	}
}

type writerToMemConn struct {
	memConn
	writeToCalled bool
}

func (c *writerToMemConn) WriteTo(w io.Writer) (int64, error) {
	c.writeToCalled = true
	return c.r.WriteTo(w)
}

func TestConnWriteToTCPConsumesHeaderAndDelegates(t *testing.T) {
	payload := bytes.Repeat([]byte("VLESS-TCP-PAYLOAD"), 1024)
	var wire bytes.Buffer
	// VLESS response header: version=0, addonsLen=3, addons="abc"
	wire.Write([]byte{0x00, 0x03, 'a', 'b', 'c'})
	wire.Write(payload)

	inner := &writerToMemConn{memConn: memConn{r: &wire, w: bytes.NewBuffer(nil)}}
	c, err := NewConn(inner, Metadata{
		Metadata: vmess.Metadata{
			Metadata: protocol.Metadata{
				IsClient: true,
				Type:     protocol.MetadataTypeIPv4,
				Hostname: "127.0.0.1",
				Port:     443,
			},
			Network: "tcp",
		},
	}, make([]byte, 16))
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	defer c.Close()

	tc := &tcpConn{Conn: c}
	var dst bytes.Buffer
	n, err := io.Copy(&dst, tc)
	if err != nil {
		t.Fatalf("io.Copy: %v", err)
	}
	if n != int64(len(payload)) || !bytes.Equal(dst.Bytes(), payload) {
		t.Fatalf("copied %d bytes (match=%v), want %d", n, bytes.Equal(dst.Bytes(), payload), len(payload))
	}
	if !inner.writeToCalled {
		t.Fatal("expected tcpConn.WriteTo to delegate to inner c.Conn (WriteTo fast path)")
	}
}

func TestConnWriteToTCPHeaderErrorPersists(t *testing.T) {
	inner := &writerToMemConn{memConn: memConn{r: bytes.NewBuffer([]byte{0x01, 0x00, 'R', 'A', 'W'}), w: bytes.NewBuffer(nil)}}
	c, err := NewConn(inner, Metadata{
		Metadata: vmess.Metadata{
			Metadata: protocol.Metadata{
				IsClient: true,
				Type:     protocol.MetadataTypeIPv4,
				Hostname: "127.0.0.1",
				Port:     443,
			},
			Network: "tcp",
		},
	}, make([]byte, 16))
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	defer c.Close()

	tc := &tcpConn{Conn: c}
	var dst bytes.Buffer
	if _, err := io.Copy(&dst, tc); err == nil {
		t.Fatal("expected WriteTo to fail on invalid VLESS response version")
	}
	if inner.writeToCalled {
		t.Fatal("WriteTo must not delegate to c.Conn when VLESS header parsing fails")
	}
}

func TestConnWriteToUDPDomainAddrAndClosed(t *testing.T) {
	inner := &memConn{r: bytes.NewBuffer(nil), w: bytes.NewBuffer(nil)}
	c, err := NewConn(inner, Metadata{
		Metadata: vmess.Metadata{
			Metadata: protocol.Metadata{
				IsClient: true,
				Type:     protocol.MetadataTypeIPv4,
				Hostname: "127.0.0.1",
				Port:     53,
			},
			Network: "udp",
		},
	}, make([]byte, 16))
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	n, err := c.WriteTo([]byte("hello"), netproxy.NewAddr("udp", "dns.google:53"))
	if err != nil || n != 5 {
		t.Fatalf("WriteTo(domain) = (%d, %v), want (5, nil)", n, err)
	}
	_ = c.Close()
	if _, err := c.WriteTo([]byte("after"), netproxy.NewAddr("udp", "dns.google:53")); err != net.ErrClosed {
		t.Fatalf("WriteTo after Close err = %v, want net.ErrClosed", err)
	}
}

type countingWriteMemConn struct {
	memConn
	writes int
}

func (c *countingWriteMemConn) Write(p []byte) (int, error) {
	c.writes++
	return c.memConn.Write(p)
}

func TestFlushHeaderSkipsAfterOnceWrite(t *testing.T) {
	inner := &countingWriteMemConn{memConn: memConn{r: bytes.NewBuffer(nil), w: bytes.NewBuffer(nil)}}
	c, err := NewConn(inner, Metadata{
		Metadata: vmess.Metadata{
			Metadata: protocol.Metadata{
				IsClient: true,
				Type:     protocol.MetadataTypeIPv4,
				Hostname: "127.0.0.1",
				Port:     443,
			},
			Network: "tcp",
		},
	}, make([]byte, 16))
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	defer c.Close()

	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	before := inner.writes
	c.flushHeader()
	if inner.writes != before {
		t.Fatalf("flushHeader invoked underlying Write after onceWrite: writes %d -> %d", before, inner.writes)
	}
}

func TestPassword2KeyHashesNonUUIDLengths32To36(t *testing.T) {
	validUUID := "b831381d-6324-4d53-ad4f-8cda48b30811"
	gotUUID, err := Password2Key(validUUID)
	if err != nil || len(gotUUID) != 16 {
		t.Fatalf("Password2Key(validUUID) = (%x, %v)", gotUUID, err)
	}
	for _, pw := range []string{
		"this-is-a-32-byte-non-uuid-pass!",
		"this-is-a-36-byte-non-uuid-password!",
		"short-pass",
	} {
		got, err := Password2Key(pw)
		if err != nil || len(got) != 16 {
			t.Fatalf("Password2Key(%q) = (%x, %v), want 16-byte UUIDv5", pw, got, err)
		}
	}
}
