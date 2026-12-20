package fastrand

import (
	crand "crypto/rand"
	"math/rand/v2"
	"sync"
)

var chachaPool = sync.Pool{
	New: func() any {
		var seed [32]byte
		if _, err := crand.Read(seed[:]); err != nil {
			panic(err)
		}
		return rand.NewChaCha8(seed)
	},
}

func Intn(n int) int       { return rand.IntN(n) }
func Int() int             { return rand.Int() }
func Int31n(n int32) int32 { return rand.Int32N(n) }
func Int63n(n int64) int64 { return rand.Int64N(n) }
func Uint32() uint32       { return rand.Uint32() }
func Uint64() uint64       { return rand.Uint64() }
func Float64() float64     { return rand.Float64() }

func Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	r := chachaPool.Get().(*rand.ChaCha8)
	n, err := r.Read(p)
	chachaPool.Put(r)
	return n, err
}
