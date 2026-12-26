package shadowsocks

import (
	"github.com/daeuniverse/outbound/pkg/fastrand"
)

type SaltGenerator interface {
	Get(buf []byte) []byte
	Close() error
}
type RandomSaltGenerator struct{}

func NewRandomSaltGenerator(_ int) (*RandomSaltGenerator, error) {
	return &RandomSaltGenerator{}, nil
}

func (g *RandomSaltGenerator) Get(buf []byte) []byte {
	fastrand.Read(buf)
	return buf
}

func (g *RandomSaltGenerator) Close() error {
	return nil
}
