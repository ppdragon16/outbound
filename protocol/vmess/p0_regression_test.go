package vmess

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"unsafe"

	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol"
)

// inPlaceIdentityAEAD mirrors real AEADs (AES-GCM, ChaCha20-Poly1305) by
// writing into dst in place so out aliases the pooled buffer b.
type inPlaceIdentityAEAD struct {
	overhead int
}

func (a inPlaceIdentityAEAD) NonceSize() int { return 12 }
func (a inPlaceIdentityAEAD) Overhead() int  { return a.overhead }
func (a inPlaceIdentityAEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	out := append(dst, plaintext...)
	for range a.overhead {
		out = append(out, 0)
	}
	return out
}
func (a inPlaceIdentityAEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	return append(dst, ciphertext[:len(ciphertext)-a.overhead]...), nil
}

var _ cipher.AEAD = inPlaceIdentityAEAD{}

type fixedPaddingGenerator struct{ pad uint16 }

func (g fixedPaddingGenerator) NextPaddingLen() uint16 { return g.pad }
func (g fixedPaddingGenerator) MaxPaddingLen() uint16  { return g.pad }

// TestLeftToReadNotDoublePutOnClose verifies that draining c.leftToRead clears
// the pointer so a subsequent Close() cannot double-put a buffer that may
// already be checked out by another connection.
func TestLeftToReadNotDoublePutOnClose(t *testing.T) {
	payload := bytes.Repeat([]byte("A"), 200)
	framed := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(payload)))
	copy(framed[2:], payload)

	c := &Conn{
		Conn: &bufferConn{Buffer: bytes.NewBuffer(framed)},
		metadata: Metadata{
			Metadata: protocol.Metadata{IsClient: true},
			Network:  "tcp",
		},
	}
	c.initRead.Do(func() {})
	c.readChunkSizeParser = PlainChunkSizeParser{}
	c.readPaddingGenerator = PlainPaddingGenerator{}
	c.readNonceGenerator = func() []byte { return make([]byte, 12) }
	c.readBodyCipher = inPlaceIdentityAEAD{}

	// First read consumes half the chunk, populating c.leftToRead.
	part1 := make([]byte, 80)
	n, err := c.Read(part1)
	if err != nil || n != 80 {
		t.Fatalf("first Read = (%d, %v), want (80, nil)", n, err)
	}
	if c.leftToRead == nil {
		t.Fatal("expected c.leftToRead to be populated after partial chunk read")
	}

	// Second read drains the rest and returns the buffer to the pool.
	part2 := make([]byte, 120)
	n, err = c.Read(part2)
	if err != nil || n != 120 {
		t.Fatalf("second Read = (%d, %v), want (120, nil)", n, err)
	}
	if c.leftToRead != nil || c.indexToRead != 0 {
		t.Fatalf("expected leftToRead=nil, indexToRead=0 after drain, got len=%d idx=%d", len(c.leftToRead), c.indexToRead)
	}

	// Acquire a buffer from the same size class (256B) so if Close() were to
	// double-put c.leftToRead, a second checkout would alias this live buffer.
	live := pool.GetBuffer(200)
	defer pool.PutBuffer(live)

	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	other := pool.GetBuffer(200)
	defer pool.PutBuffer(other)

	if unsafe.SliceData(live) == unsafe.SliceData(other) {
		t.Fatal("Close() double-put c.leftToRead and caused pool aliasing between two live buffers")
	}
}

// TestReadChunkRejectsSizeSmallerThanMinimum verifies malformed chunk lengths
// smaller than padding + AEAD overhead return an error instead of panicking on
// a negative slice bound.
func TestReadChunkRejectsSizeSmallerThanMinimum(t *testing.T) {
	cases := []struct {
		name     string
		size     uint16
		padding  uint16
		overhead int
	}{
		{name: "size_lt_padding", size: 5, padding: 20, overhead: 0},
		{name: "size_lt_overhead", size: 10, padding: 0, overhead: 16},
		{name: "size_lt_padding_plus_overhead", size: 20, padding: 10, overhead: 16},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var wire [2]byte
			binary.BigEndian.PutUint16(wire[:], tc.size)

			c := &Conn{
				Conn: &bufferConn{Buffer: bytes.NewBuffer(wire[:])},
				metadata: Metadata{
					Metadata: protocol.Metadata{IsClient: true},
					Network:  "tcp",
				},
			}
			c.initRead.Do(func() {})
			c.readChunkSizeParser = PlainChunkSizeParser{}
			c.readPaddingGenerator = fixedPaddingGenerator{pad: tc.padding}
			c.readNonceGenerator = func() []byte { return make([]byte, 12) }
			c.readBodyCipher = inPlaceIdentityAEAD{overhead: tc.overhead}

			buf := make([]byte, 64)
			_, err := c.Read(buf)
			if err == nil {
				t.Fatalf("expected error for size=%d < padding=%d + overhead=%d", tc.size, tc.padding, tc.overhead)
			}
			if !strings.Contains(err.Error(), "invalid chunk size") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

// TestClientRejectsShortResponseHeader verifies response headers shorter than
// the 4-byte VMess response header are rejected before indexing buf[0]/buf[2].
func TestClientRejectsShortResponseHeader(t *testing.T) {
	for headerLen := 0; headerLen < 4; headerLen++ {
		c := &Conn{
			metadata: Metadata{
				Metadata: protocol.Metadata{IsClient: true, Cipher: string(CipherAES128GCM)},
				Network:  "tcp",
			},
			NewAEAD:      NewAesGcm,
			responseAuth: 0x55,
		}
		for i := range c.responseBodyKey {
			c.responseBodyKey[i] = byte(i + 1)
			c.responseBodyIV[i] = byte(i + 17)
		}

		encHeader, err := c.EncryptRespHeaderFromPool(make([]byte, headerLen))
		if err != nil {
			t.Fatalf("EncryptRespHeaderFromPool(%d): %v", headerLen, err)
		}
		wire := append([]byte(nil), encHeader...)
		pool.PutBuffer(encHeader)

		c.Conn = &bufferConn{Buffer: bytes.NewBuffer(wire)}
		_, err = c.Read(make([]byte, 16))
		if err == nil || !strings.Contains(err.Error(), "invalid response header size") {
			t.Fatalf("headerLen=%d: Read err = %v, want invalid response header size", headerLen, err)
		}
	}
}

// TestRespHeaderFromPoolZeroesDirtyPoolBytes verifies RespHeaderFromPool
// explicitly clears bytes 1..3 so recycled pool contents never leak into
// Option/Cmd/InstructionLen.
func TestRespHeaderFromPoolZeroesDirtyPoolBytes(t *testing.T) {
	// Poison the 4-byte size class (or 16-byte minimum class) with non-zero bytes.
	dirty := pool.GetBuffer(4)
	for i := range dirty {
		dirty[i] = 0xFF
	}
	pool.PutBuffer(dirty)

	hdr := RespHeaderFromPool(0x42)
	defer pool.PutBuffer(hdr)

	want := []byte{0x42, 0x00, 0x00, 0x00}
	if !bytes.Equal(hdr, want) {
		t.Fatalf("RespHeaderFromPool = %x, want %x", hdr, want)
	}
}

// TestWriteToAddrPortReturnsPayloadLength verifies WriteToAddrPort returns
// len(p) rather than len(p) + packetAddrLen.
func TestWriteToAddrPortReturnsPayloadLength(t *testing.T) {
	addr := netip.MustParseAddrPort("203.0.113.10:53")
	c := newWriteOnlyPacketAddrConn()

	payload := bytes.Repeat([]byte{0x5A}, 100)
	n, err := c.WriteToAddrPort(payload, addr)
	if err != nil {
		t.Fatalf("WriteToAddrPort: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("WriteToAddrPort returned n=%d, want %d", n, len(payload))
	}
}

// TestResolveDialTgtAddrPortConcurrentSafe verifies concurrent Write and
// ReadFromAddrPort do not race when lazily populating dialTgtAddrPort.
func TestResolveDialTgtAddrPortConcurrentSafe(t *testing.T) {
	c := &Conn{
		dialTgt: "203.0.113.10:53",
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ap, err := c.resolveDialTgtAddrPort()
			if err != nil {
				t.Errorf("resolveDialTgtAddrPort: %v", err)
				return
			}
			if ap != netip.MustParseAddrPort("203.0.113.10:53") {
				t.Errorf("got %v", ap)
			}
		}()
	}
	wg.Wait()
}
