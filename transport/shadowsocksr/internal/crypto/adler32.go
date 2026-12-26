package crypto

import (
	"encoding/binary"
	"hash/adler32"
)

func CalcAdler32(input []byte) uint32 {
	return adler32.Checksum(input)
}

func CheckAdler32(input []byte, l int) bool {
	return adler32.Checksum(input[:l-4]) == binary.LittleEndian.Uint32(input[l-4:])
}
