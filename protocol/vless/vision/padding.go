package vision

import (
	"bytes"

	"github.com/google/uuid"
)

const (
	PaddingHeaderLen = len(uuid.Nil) + 1 + 2 + 2 // =21

	commandPaddingContinue byte = 0x00
	commandPaddingEnd      byte = 0x01
	commandPaddingDirect   byte = 0x02

	BufferSize = 32 * 1024
)

func ReshapeBytes(b []byte) (_ []byte, b2 []byte) {
	if len(b) < BufferSize-PaddingHeaderLen {
		return b, nil
	}
	index := bytes.LastIndex(b, tlsApplicationDataStart)
	if index < PaddingHeaderLen || index > BufferSize-PaddingHeaderLen {
		index = BufferSize / 2
	}
	b2 = b[index:]
	b = b[:index]
	return b, b2
}
