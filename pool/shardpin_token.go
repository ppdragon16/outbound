// SPDX-License-Identifier: AGPL-3.0-only

//go:build noprocpin

package pool

import (
	"sync"
	"sync/atomic"
)

// Fallback shard selection for builds where runtime.procPin cannot be
// referenced: a stable per-P shard index comes from a sync.Pool of tiny
// index tokens. GC clearing the pool only loses the hint (never a buffer).

var (
	l1ShardTokens  [numL1Shards]uint8
	l1AffinityPool sync.Pool
	l1ShardSeq     atomic.Uint64
)

func init() {
	for i := range l1ShardTokens {
		l1ShardTokens[i] = uint8(i)
	}
}

func acquireL1Token() *uint8 {
	if v := l1AffinityPool.Get(); v != nil {
		return v.(*uint8)
	}
	idx := uint8(l1ShardSeq.Add(1) % uint64(activeL1Shards))
	return &l1ShardTokens[idx]
}

// shardPinIndex returns the L1 shard index for the current P via the token
// pool.
func shardPinIndex() uint8 {
	tok := acquireL1Token()
	idx := *tok
	l1AffinityPool.Put(tok)
	return idx
}
