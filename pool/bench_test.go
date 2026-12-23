// SPDX-License-Identifier: AGPL-3.0-only

package pool

import (
	"strconv"
	"testing"
)

// BenchmarkGetBufferPutBuffer measures the per-call hot path of the class
// pool: one buffer checked out and returned (the shape the relay and the quic
// hooks use for every packet).
func BenchmarkGetBufferPutBuffer(b *testing.B) {
	for _, size := range []int{1452, 6000, 20480} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				buf := GetBuffer(size)
				PutBuffer(buf)
			}
		})
	}
}

// TestL1ShardCountFor pins that the shard count is a power of two in
// [2, numL1Shards] so lockL1Shard can mask instead of divide.
func TestL1ShardCountFor(t *testing.T) {
	for procs, want := range map[int]int{1: 2, 2: 2, 3: 4, 4: 4, 5: 8, 6: 8, 7: 8, 8: 8, 16: 8, 64: 8} {
		if got := l1ShardCountFor(procs); got != want {
			t.Fatalf("l1ShardCountFor(%d) = %d, want %d", procs, got, want)
		}
	}
}

// TestShardPinIndexInRange pins that the per-P shard index stays within the
// active shards and matches the mask the init derived.
func TestShardPinIndexInRange(t *testing.T) {
	n := activeL1Shards
	if n < 2 || n > numL1Shards || n&(n-1) != 0 {
		t.Fatalf("activeL1Shards = %d, want a power of two in [2, %d]", n, numL1Shards)
	}
	if l1ShardMask != uint8(n-1) {
		t.Fatalf("l1ShardMask = %d, want %d", l1ShardMask, n-1)
	}
	for i := 0; i < 1000; i++ {
		if idx := shardPinIndex(); int(idx) >= n {
			t.Fatalf("shardPinIndex() = %d, want < %d", idx, n)
		}
	}
}
