package vmess

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"io"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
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
	c.readInitialized = true
	c.readChunkSizeParser = PlainChunkSizeParser{}
	c.readPaddingGenerator = PlainPaddingGenerator{}
	c.readNonce.size = 12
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
			c.readInitialized = true
			c.readChunkSizeParser = PlainChunkSizeParser{}
			c.readPaddingGenerator = fixedPaddingGenerator{pad: tc.padding}
			c.readNonce.size = 12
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

type countingBufferConn struct {
	bufferConn
	writes atomic.Int32
}

func (c *countingBufferConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	return c.Buffer.Write(p)
}

func TestWriteStreamCoalescesMultiChunkAndRoundTrips(t *testing.T) {
	for _, masking := range []bool{false, true} {
		name := "plain"
		if masking {
			name = "masked_padded"
		}
		t.Run(name, func(t *testing.T) {
			key := bytes.Repeat([]byte{0x42}, 16)
			iv := bytes.Repeat([]byte{0x24}, 16)

			wire := &countingBufferConn{bufferConn: bufferConn{Buffer: bytes.NewBuffer(nil)}}
			wConn := &Conn{
				Conn: wire,
				metadata: Metadata{
					Metadata: protocol.Metadata{IsClient: true},
					Network:  "tcp",
				},
			}
			wConn.initWrite.Do(func() {})
			var err error
			if wConn.writeBodyCipher, err = NewAesGcm(key); err != nil {
				t.Fatal(err)
			}
			if masking {
				p := NewShakeSizeParser(iv)
				wConn.writeChunkSizeParser = p
				wConn.writePaddingGenerator = p
			} else {
				wConn.writeChunkSizeParser = PlainChunkSizeParser{}
				wConn.writePaddingGenerator = PlainPaddingGenerator{}
			}
			wConn.writeNonce.init(iv, wConn.writeBodyCipher.NonceSize())

			// 48 KiB splits into 3+ VMess AEAD chunks, all of which must coalesce
			// into a single underlying Write syscall.
			payload := make([]byte, 48<<10)
			for i := range payload {
				payload[i] = byte(i*31 + 7)
			}
			n, err := wConn.Write(payload)
			if err != nil || n != len(payload) {
				t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(payload))
			}
			if got := wire.writes.Load(); got != 1 {
				t.Fatalf("underlying Write count = %d, want 1 (coalesced)", got)
			}
			// Also write a larger 100 KiB payload (>64 KiB cap) to exercise multi-batch flushing.
			bigPayload := make([]byte, 100<<10)
			for i := range bigPayload {
				bigPayload[i] = byte(i*17 + 3)
			}
			if n, err := wConn.Write(bigPayload); err != nil || n != len(bigPayload) {
				t.Fatalf("big Write = (%d, %v), want (%d, nil)", n, err, len(bigPayload))
			}
			// Send terminal zero-length chunk so reader sees EOF cleanly.
			if _, err := wConn.Write(nil); err != nil {
				t.Fatalf("terminal Write: %v", err)
			}

			rConn := &Conn{
				Conn: &bufferConn{Buffer: bytes.NewBuffer(wire.Buffer.Bytes())},
				metadata: Metadata{
					Metadata: protocol.Metadata{IsClient: true},
					Network:  "tcp",
				},
			}
			rConn.readInitialized = true
			if rConn.readBodyCipher, err = NewAesGcm(key); err != nil {
				t.Fatal(err)
			}
			if masking {
				p := NewShakeSizeParser(iv)
				rConn.readChunkSizeParser = p
				rConn.readPaddingGenerator = p
			} else {
				rConn.readChunkSizeParser = PlainChunkSizeParser{}
				rConn.readPaddingGenerator = PlainPaddingGenerator{}
			}
			rConn.readNonce.init(iv, rConn.readBodyCipher.NonceSize())

			want := append(append([]byte(nil), payload...), bigPayload...)
			got, err := io.ReadAll(rConn)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("round-trip mismatch: got %d bytes, want %d bytes", len(got), len(want))
			}
			if err := rConn.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			rConn.readMutex.Lock()
			leaked := rConn.reader != nil || rConn.leftToRead != nil
			rConn.readMutex.Unlock()
			if leaked {
				t.Fatal("AdaptiveReader or leftToRead not released after Close")
			}
		})
	}
}

type blockingReadConn struct {
	bufferConn
	entered chan struct{}
	closed  chan struct{}
}

func (c *blockingReadConn) Read(p []byte) (int, error) {
	select {
	case <-c.entered:
	default:
		close(c.entered)
	}
	<-c.closed
	return 0, io.EOF
}

func (c *blockingReadConn) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return nil
}

func TestReadPacketIntoReleasesReaderOnConcurrentClose(t *testing.T) {
	underlay := &blockingReadConn{
		entered: make(chan struct{}),
		closed:  make(chan struct{}),
	}
	c := &Conn{
		Conn: underlay,
		metadata: Metadata{
			Metadata: protocol.Metadata{IsClient: true},
			Network:  "udp",
		},
	}
	c.readInitialized = true
	c.readChunkSizeParser = PlainChunkSizeParser{}
	c.readPaddingGenerator = PlainPaddingGenerator{}
	c.readNonce.size = 12
	c.readBodyCipher = inPlaceIdentityAEAD{}

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _, _ = c.readPacketInto(make([]byte, 128))
	}()

	<-underlay.entered
	// Close runs while readPacketInto holds readMutex (TryLock fails),
	// so readPacketInto's defer must release c.reader.
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	<-done

	c.readMutex.Lock()
	leaked := c.reader != nil || c.leftToRead != nil
	c.readMutex.Unlock()
	if leaked {
		t.Fatal("AdaptiveReader or leftToRead leaked after readPacketInto + concurrent Close")
	}
}

func TestWritePacketFlushesPreWriteOnOversizedDatagram(t *testing.T) {
	var wire bytes.Buffer
	c := &Conn{
		Conn:                  &preWriteCaptureConn{w: &wire},
		writeBodyCipher:       inPlaceIdentityAEAD{overhead: 16},
		writePaddingGenerator: fixedPaddingGenerator{pad: 0},
	}
	preWrite := []byte("RESP-HEADER")
	_, err := c.writePacket(make([]byte, 70000), preWrite)
	if err == nil {
		t.Fatal("expected ErrDatagramTooLarge")
	}
	if !bytes.Equal(wire.Bytes(), preWrite) {
		t.Fatalf("preWrite not flushed on oversized datagram: got %q, want %q", wire.Bytes(), preWrite)
	}
}

type preWriteCaptureConn struct {
	blockingReadConn
	w *bytes.Buffer
}

func (c *preWriteCaptureConn) Write(p []byte) (int, error) { return c.w.Write(p) }
