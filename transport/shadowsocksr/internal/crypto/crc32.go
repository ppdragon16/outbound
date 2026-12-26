package crypto

import (
	"encoding/binary"
	"hash/crc32"
)

func CalcCRC32(input []byte, length int) uint32 {
	return crc32.ChecksumIEEE(input[:length])
}

func SetCRC32(buffer []byte, length int) {
	crc := crc32.ChecksumIEEE(buffer[:length-4])
	binary.LittleEndian.PutUint32(buffer[length-4:], crc^0xFFFFFFFF)
}
