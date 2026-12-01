package obfs

import (
	"bytes"
	"sync"
	"testing"

	"golang.org/x/crypto/blake2b"
)

func TestSalamanderRoundTrip(t *testing.T) {
	psk := []byte("cry_me_a_river")
	ob, err := newSalamanderObfuscator(psk)
	if err != nil {
		t.Fatalf("newSalamanderObfuscator: %v", err)
	}
	payload := []byte("hello hy2 obfs world, this payload is longer than the salt")
	wire := make([]byte, len(payload)+smSaltLen)
	plain := make([]byte, len(payload))

	if n := ob.Obfuscate(payload, wire); n != len(payload)+smSaltLen {
		t.Fatalf("Obfuscate length = %d, want %d", n, len(payload)+smSaltLen)
	}
	if bytes.Equal(wire[smSaltLen:], payload) {
		t.Fatal("payload not obfuscated (identical to plaintext)")
	}
	if n := ob.Deobfuscate(wire, plain); n != len(payload) {
		t.Fatalf("Deobfuscate length = %d, want %d", n, len(payload))
	}
	if !bytes.Equal(plain, payload) {
		t.Fatalf("round trip mismatch: got %q want %q", plain, payload)
	}
}

func TestSalamanderSaltUniqueness(t *testing.T) {
	ob, err := newSalamanderObfuscator([]byte("psk1"))
	if err != nil {
		t.Fatalf("newSalamanderObfuscator: %v", err)
	}
	payload := []byte("same payload")
	w1 := make([]byte, len(payload)+smSaltLen)
	w2 := make([]byte, len(payload)+smSaltLen)
	ob.Obfuscate(payload, w1)
	ob.Obfuscate(payload, w2)
	if bytes.Equal(w1, w2) {
		t.Fatal("two obfuscations of same payload produced identical output (salt not random?)")
	}
}

func TestSalamanderPSKTooShort(t *testing.T) {
	if _, err := newSalamanderObfuscator([]byte("ab")); err == nil {
		t.Fatal("expected ErrPSKTooShort for 2-byte PSK")
	}
}

func TestSalamanderInvalidPacket(t *testing.T) {
	ob, err := newSalamanderObfuscator([]byte("psk1"))
	if err != nil {
		t.Fatalf("newSalamanderObfuscator: %v", err)
	}
	out := make([]byte, 16)
	if n := ob.Deobfuscate([]byte("short"), out); n != 0 {
		t.Fatalf("Deobfuscate of packet shorter than salt should return 0, got %d", n)
	}
}

// TestSalamanderWireFormat pins the wire format to the reference construction
// (apernet/hysteria extras/obfs/salamander.go): the payload is XORed with
// BLAKE2b-256(PSK || salt), the key repeated every smKeyLen bytes and
// phase-locked to the payload offset. Payload lengths sweep word and key-block
// boundaries so a change to the XOR implementation cannot drift for any size,
// and the output past outLen must stay untouched.
func TestSalamanderWireFormat(t *testing.T) {
	psks := [][]byte{
		[]byte("psk1"),
		[]byte("cry_me_a_river"),
		bytes.Repeat([]byte("k"), 120), // psk || salt fills exactly one hash block
		bytes.Repeat([]byte("K"), 200), // psk || salt spans two hash blocks
	}
	const guard = 0xA5
	for _, psk := range psks {
		ob, err := newSalamanderObfuscator(psk)
		if err != nil {
			t.Fatalf("newSalamanderObfuscator: %v", err)
		}
		for n := 0; n <= 300; n++ {
			payload := make([]byte, n)
			for i := range payload {
				payload[i] = byte(i*7 + 3)
			}
			wire := bytes.Repeat([]byte{guard}, n+smSaltLen+1)
			if got := ob.Obfuscate(payload, wire); got != n+smSaltLen {
				t.Fatalf("psk %dB payload %dB: Obfuscate = %d", len(psk), n, got)
			}
			key := blake2b.Sum256(append(append([]byte(nil), psk...), wire[:smSaltLen]...))
			for i, c := range payload {
				if want := c ^ key[i%smKeyLen]; wire[smSaltLen+i] != want {
					t.Fatalf("psk %dB payload %dB offset %d: wire byte %#x, want %#x",
						len(psk), n, i, wire[smSaltLen+i], want)
				}
			}
			if wire[n+smSaltLen] != guard {
				t.Fatalf("psk %dB payload %dB: Obfuscate wrote past outLen", len(psk), n)
			}

			plain := bytes.Repeat([]byte{guard}, n+1)
			if got := ob.Deobfuscate(wire[:n+smSaltLen], plain); got != n {
				t.Fatalf("psk %dB payload %dB: Deobfuscate = %d", len(psk), n, got)
			}
			if !bytes.Equal(plain[:n], payload) {
				t.Fatalf("psk %dB payload %dB: round trip mismatch", len(psk), n)
			}
			if plain[n] != guard {
				t.Fatalf("psk %dB payload %dB: Deobfuscate wrote past outLen", len(psk), n)
			}
		}
	}
}

// TestSalamanderShortOutputBuffer covers both "out too small" contracts: the
// obfuscator reports 0 instead of writing a truncated packet.
func TestSalamanderShortOutputBuffer(t *testing.T) {
	ob, err := newSalamanderObfuscator([]byte("psk1"))
	if err != nil {
		t.Fatalf("newSalamanderObfuscator: %v", err)
	}
	payload := []byte("0123456789abcdef")
	if n := ob.Obfuscate(payload, make([]byte, len(payload)+smSaltLen-1)); n != 0 {
		t.Fatalf("Obfuscate into a short buffer = %d, want 0", n)
	}
	wire := make([]byte, len(payload)+smSaltLen)
	if n := ob.Obfuscate(payload, wire); n != len(wire) {
		t.Fatalf("Obfuscate = %d, want %d", n, len(wire))
	}
	if n := ob.Deobfuscate(wire, make([]byte, len(payload)-1)); n != 0 {
		t.Fatalf("Deobfuscate into a short buffer = %d, want 0", n)
	}
}

// TestSalamanderConcurrent runs both directions against one obfuscator. The
// key input scratch is shared and mutex-guarded, so -race must stay clean and
// every round trip must decode.
func TestSalamanderConcurrent(t *testing.T) {
	ob, err := newSalamanderObfuscator([]byte("cry_me_a_river"))
	if err != nil {
		t.Fatalf("newSalamanderObfuscator: %v", err)
	}
	payload := bytes.Repeat([]byte("concurrent payload"), 40)
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			wire := make([]byte, len(payload)+smSaltLen)
			plain := make([]byte, len(payload))
			for i := 0; i < 2000; i++ {
				ob.Obfuscate(payload, wire)
				ob.Deobfuscate(wire, plain)
				if !bytes.Equal(plain, payload) {
					t.Error("round trip mismatch under concurrency")
					return
				}
			}
		}()
	}
	wg.Wait()
}
