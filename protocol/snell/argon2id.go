package snell

import (
	"encoding/binary"
	"sync"

	"golang.org/x/crypto/blake2b"
)

const (
	argon2Version    = 0x13
	argon2ModeID     = 2
	argon2Time       = 3
	argon2Memory     = 8
	argon2Threads    = 1
	argon2KeyLen     = 32
	argon2BlockLen   = 128
	argon2SyncPoints = 4
	argon2Lanes      = argon2Memory / argon2Threads
	argon2Segments   = argon2Lanes / argon2SyncPoints
)

type argon2Block [argon2BlockLen]uint64

type argon2Scratch struct {
	b          [argon2Memory]argon2Block
	tmp        argon2Block
	extractBuf [4 + 1024]byte
	h0         [blake2b.Size + 8]byte
	firstIn    [4 + blake2b.Size + 8]byte
}

var argon2ScratchPool = sync.Pool{
	New: func() any { return new(argon2Scratch) },
}

// argon2Slice1Offsets holds the input-independent Argon2i reference block
// offsets for the only populated Argon2i slice (n=0, slice=1) at fixed
// parameters (time=3, memory=8, threads=1).
var argon2Slice1Offsets [argon2Segments]uint32

func init() {
	var in, addresses, zero, tmp argon2Block
	in[0] = 0
	in[1] = 0
	in[2] = 1
	in[3] = argon2Memory
	in[4] = argon2Time
	in[5] = argon2ModeID
	in[6] = 1
	argon2ProcessBlock(&addresses, &in, &zero, &tmp, false)
	argon2ProcessBlock(&addresses, &addresses, &zero, &tmp, false)
	for index := uint32(0); index < argon2Segments; index++ {
		argon2Slice1Offsets[index] = argon2IndexAlpha(addresses[index], 0, 1, index)
	}
}

func (s *argon2Scratch) reset() {
	clear(s.b[:])
	clear(s.tmp[:])
	clear(s.extractBuf[:])
	clear(s.h0[:])
	clear(s.firstIn[:])
}

// argon2id3x8 computes golang.org/x/crypto/argon2.IDKey(psk, salt, 3, 8, 1, 32)[:16]
// on a single goroutine with pooled scratch buffers (zero heap allocations on
// steady-state calls and no 12-goroutine-per-call WaitGroup fan-out).
func argon2id3x8(psk, salt []byte) [16]byte {
	s := argon2ScratchPool.Get().(*argon2Scratch)
	argon2InitHash(&s.h0, psk, salt)

	// Reuse s.extractBuf[4:] as the 1024-byte output buffer during initial block
	// fill (its lifetime does not overlap with final key extraction).
	blockBuf := (*[1024]byte)(s.extractBuf[4:])
	binary.LittleEndian.PutUint32(s.h0[blake2b.Size+4:], 0)
	for j := uint32(0); j < 2; j++ {
		binary.LittleEndian.PutUint32(s.h0[blake2b.Size:], j)
		blake2bHash1024(blockBuf, &s.h0, &s.firstIn)
		for i := range s.b[j] {
			s.b[j][i] = binary.LittleEndian.Uint64(blockBuf[i*8:])
		}
	}

	for n := uint32(0); n < argon2Time; n++ {
		xor := n > 0
		for slice := uint32(0); slice < argon2SyncPoints; slice++ {
			if n == 0 && slice == 0 {
				continue
			}
			offset := slice * argon2Segments
			for index := uint32(0); index < argon2Segments; index++ {
				prev := offset - 1
				if offset == 0 {
					prev = argon2Lanes - 1
				}
				var newOffset uint32
				if n == 0 && slice == 1 {
					newOffset = argon2Slice1Offsets[index]
				} else {
					newOffset = argon2IndexAlpha(s.b[prev][0], n, slice, index)
				}
				argon2ProcessBlock(&s.b[offset], &s.b[prev], &s.b[newOffset], &s.tmp, xor)
				offset++
			}
		}
	}

	binary.LittleEndian.PutUint32(s.extractBuf[:4], argon2KeyLen)
	for i, v := range s.b[argon2Memory-1] {
		binary.LittleEndian.PutUint64(s.extractBuf[4+i*8:], v)
	}
	sum := blake2b.Sum256(s.extractBuf[:])

	var key [16]byte
	copy(key[:], sum[:16])

	s.reset()
	argon2ScratchPool.Put(s)
	return key
}

func argon2InitHash(h0 *[blake2b.Size + 8]byte, psk, salt []byte) {
	// 24B params + 4B len(psk) + psk + 4B len(salt) + salt + 4B len(key=0) + 4B len(data=0)
	var params [24]byte
	binary.LittleEndian.PutUint32(params[0:4], argon2Threads)
	binary.LittleEndian.PutUint32(params[4:8], argon2KeyLen)
	binary.LittleEndian.PutUint32(params[8:12], argon2Memory)
	binary.LittleEndian.PutUint32(params[12:16], argon2Time)
	binary.LittleEndian.PutUint32(params[16:20], argon2Version)
	binary.LittleEndian.PutUint32(params[20:24], argon2ModeID)

	total := len(params) + 4 + len(psk) + 4 + len(salt) + 8
	if total <= 512 {
		var buf [512]byte
		off := copy(buf[:], params[:])
		binary.LittleEndian.PutUint32(buf[off:], uint32(len(psk)))
		off += 4
		off += copy(buf[off:], psk)
		binary.LittleEndian.PutUint32(buf[off:], uint32(len(salt)))
		off += 4
		off += copy(buf[off:], salt)
		// secret len = 0 and data len = 0 are already zeroed in buf.
		off += 8
		sum := blake2b.Sum512(buf[:off])
		copy(h0[:blake2b.Size], sum[:])
		return
	}

	b2, _ := blake2b.New512(nil)
	var tmp [4]byte
	b2.Write(params[:])
	binary.LittleEndian.PutUint32(tmp[:], uint32(len(psk)))
	b2.Write(tmp[:])
	b2.Write(psk)
	binary.LittleEndian.PutUint32(tmp[:], uint32(len(salt)))
	b2.Write(tmp[:])
	b2.Write(salt)
	binary.LittleEndian.PutUint32(tmp[:], 0)
	b2.Write(tmp[:])
	b2.Write(tmp[:])
	b2.Sum(h0[:0])
}

func blake2bHash1024(out *[1024]byte, in *[blake2b.Size + 8]byte, firstIn *[4 + blake2b.Size + 8]byte) {
	binary.LittleEndian.PutUint32(firstIn[:4], 1024)
	copy(firstIn[4:], in[:])
	v := blake2b.Sum512(firstIn[:])
	copy(out[:32], v[:32])
	for off := 32; off < 1024-blake2b.Size; off += 32 {
		v = blake2b.Sum512(v[:])
		copy(out[off:off+32], v[:32])
	}
	v = blake2b.Sum512(v[:])
	copy(out[1024-blake2b.Size:], v[:])
}

func argon2IndexAlpha(randVal uint64, n, slice, index uint32) uint32 {
	// Single-lane specialization (threads=1, lane=refLane=0).
	m := uint32(3 * argon2Segments)
	s := ((slice + 1) % argon2SyncPoints) * argon2Segments
	m += index
	if n == 0 {
		m = slice * argon2Segments
		s = 0
		m += index
	}
	m--
	p := randVal & 0xFFFFFFFF
	p = (p * p) >> 32
	p = (p * uint64(m)) >> 32
	return uint32((uint64(s) + uint64(m) - (p + 1)) % argon2Lanes)
}

func argon2ProcessBlock(out, in1, in2, t *argon2Block, xor bool) {
	for i := range t {
		t[i] = in1[i] ^ in2[i]
	}
	for i := 0; i < argon2BlockLen; i += 16 {
		argon2Blamka(
			&t[i+0], &t[i+1], &t[i+2], &t[i+3],
			&t[i+4], &t[i+5], &t[i+6], &t[i+7],
			&t[i+8], &t[i+9], &t[i+10], &t[i+11],
			&t[i+12], &t[i+13], &t[i+14], &t[i+15],
		)
	}
	for i := 0; i < argon2BlockLen/8; i += 2 {
		argon2Blamka(
			&t[i], &t[i+1], &t[16+i], &t[16+i+1],
			&t[32+i], &t[32+i+1], &t[48+i], &t[48+i+1],
			&t[64+i], &t[64+i+1], &t[80+i], &t[80+i+1],
			&t[96+i], &t[96+i+1], &t[112+i], &t[112+i+1],
		)
	}
	if xor {
		for i := range t {
			out[i] ^= in1[i] ^ in2[i] ^ t[i]
		}
	} else {
		for i := range t {
			out[i] = in1[i] ^ in2[i] ^ t[i]
		}
	}
}

func argon2Blamka(t00, t01, t02, t03, t04, t05, t06, t07, t08, t09, t10, t11, t12, t13, t14, t15 *uint64) {
	v00, v01, v02, v03 := *t00, *t01, *t02, *t03
	v04, v05, v06, v07 := *t04, *t05, *t06, *t07
	v08, v09, v10, v11 := *t08, *t09, *t10, *t11
	v12, v13, v14, v15 := *t12, *t13, *t14, *t15

	v00 += v04 + 2*uint64(uint32(v00))*uint64(uint32(v04))
	v12 ^= v00
	v12 = v12>>32 | v12<<32
	v08 += v12 + 2*uint64(uint32(v08))*uint64(uint32(v12))
	v04 ^= v08
	v04 = v04>>24 | v04<<40

	v00 += v04 + 2*uint64(uint32(v00))*uint64(uint32(v04))
	v12 ^= v00
	v12 = v12>>16 | v12<<48
	v08 += v12 + 2*uint64(uint32(v08))*uint64(uint32(v12))
	v04 ^= v08
	v04 = v04>>63 | v04<<1

	v01 += v05 + 2*uint64(uint32(v01))*uint64(uint32(v05))
	v13 ^= v01
	v13 = v13>>32 | v13<<32
	v09 += v13 + 2*uint64(uint32(v09))*uint64(uint32(v13))
	v05 ^= v09
	v05 = v05>>24 | v05<<40

	v01 += v05 + 2*uint64(uint32(v01))*uint64(uint32(v05))
	v13 ^= v01
	v13 = v13>>16 | v13<<48
	v09 += v13 + 2*uint64(uint32(v09))*uint64(uint32(v13))
	v05 ^= v09
	v05 = v05>>63 | v05<<1

	v02 += v06 + 2*uint64(uint32(v02))*uint64(uint32(v06))
	v14 ^= v02
	v14 = v14>>32 | v14<<32
	v10 += v14 + 2*uint64(uint32(v10))*uint64(uint32(v14))
	v06 ^= v10
	v06 = v06>>24 | v06<<40

	v02 += v06 + 2*uint64(uint32(v02))*uint64(uint32(v06))
	v14 ^= v02
	v14 = v14>>16 | v14<<48
	v10 += v14 + 2*uint64(uint32(v10))*uint64(uint32(v14))
	v06 ^= v10
	v06 = v06>>63 | v06<<1

	v03 += v07 + 2*uint64(uint32(v03))*uint64(uint32(v07))
	v15 ^= v03
	v15 = v15>>32 | v15<<32
	v11 += v15 + 2*uint64(uint32(v11))*uint64(uint32(v15))
	v07 ^= v11
	v07 = v07>>24 | v07<<40

	v03 += v07 + 2*uint64(uint32(v03))*uint64(uint32(v07))
	v15 ^= v03
	v15 = v15>>16 | v15<<48
	v11 += v15 + 2*uint64(uint32(v11))*uint64(uint32(v15))
	v07 ^= v11
	v07 = v07>>63 | v07<<1

	v00 += v05 + 2*uint64(uint32(v00))*uint64(uint32(v05))
	v15 ^= v00
	v15 = v15>>32 | v15<<32
	v10 += v15 + 2*uint64(uint32(v10))*uint64(uint32(v15))
	v05 ^= v10
	v05 = v05>>24 | v05<<40

	v00 += v05 + 2*uint64(uint32(v00))*uint64(uint32(v05))
	v15 ^= v00
	v15 = v15>>16 | v15<<48
	v10 += v15 + 2*uint64(uint32(v10))*uint64(uint32(v15))
	v05 ^= v10
	v05 = v05>>63 | v05<<1

	v01 += v06 + 2*uint64(uint32(v01))*uint64(uint32(v06))
	v12 ^= v01
	v12 = v12>>32 | v12<<32
	v11 += v12 + 2*uint64(uint32(v11))*uint64(uint32(v12))
	v06 ^= v11
	v06 = v06>>24 | v06<<40

	v01 += v06 + 2*uint64(uint32(v01))*uint64(uint32(v06))
	v12 ^= v01
	v12 = v12>>16 | v12<<48
	v11 += v12 + 2*uint64(uint32(v11))*uint64(uint32(v12))
	v06 ^= v11
	v06 = v06>>63 | v06<<1

	v02 += v07 + 2*uint64(uint32(v02))*uint64(uint32(v07))
	v13 ^= v02
	v13 = v13>>32 | v13<<32
	v08 += v13 + 2*uint64(uint32(v08))*uint64(uint32(v13))
	v07 ^= v08
	v07 = v07>>24 | v07<<40

	v02 += v07 + 2*uint64(uint32(v02))*uint64(uint32(v07))
	v13 ^= v02
	v13 = v13>>16 | v13<<48
	v08 += v13 + 2*uint64(uint32(v08))*uint64(uint32(v13))
	v07 ^= v08
	v07 = v07>>63 | v07<<1

	v03 += v04 + 2*uint64(uint32(v03))*uint64(uint32(v04))
	v14 ^= v03
	v14 = v14>>32 | v14<<32
	v09 += v14 + 2*uint64(uint32(v09))*uint64(uint32(v14))
	v04 ^= v09
	v04 = v04>>24 | v04<<40

	v03 += v04 + 2*uint64(uint32(v03))*uint64(uint32(v04))
	v14 ^= v03
	v14 = v14>>16 | v14<<48
	v09 += v14 + 2*uint64(uint32(v09))*uint64(uint32(v14))
	v04 ^= v09
	v04 = v04>>63 | v04<<1

	*t00, *t01, *t02, *t03 = v00, v01, v02, v03
	*t04, *t05, *t06, *t07 = v04, v05, v06, v07
	*t08, *t09, *t10, *t11 = v08, v09, v10, v11
	*t12, *t13, *t14, *t15 = v12, v13, v14, v15
}
