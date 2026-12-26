package proto

import "bytes"

func init() {
	register("auth_aes128_sha1", NewAuthAES128SHA1)
}

func NewAuthAES128SHA1() IProtocol {
	a := &authAES128{
		salt:    "auth_aes128_sha1",
		useSHA1: true,
		packID:  1,
		recvInfo: recvInfo{
			recvID: 1,
			buffer: &bytes.Buffer{},
		},
	}
	return a
}
