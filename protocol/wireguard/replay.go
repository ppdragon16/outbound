package wireguard

// replayFilter implements the RFC 6479 sliding-window anti-replay filter used
// by WireGuard (8192-bit window across 128 uint64 ring blocks).
// Not safe for concurrent use without external synchronization.
type replayFilter struct {
	last uint64
	ring [replayRingBlocks]uint64
}

const (
	replayBlockBitLog = 6
	replayBlockBits   = 1 << replayBlockBitLog
	replayRingBlocks  = 1 << 7
	replayWindowSize  = (replayRingBlocks - 1) * replayBlockBits
	replayBlockMask   = replayRingBlocks - 1
	replayBitMask     = replayBlockBits - 1
)

func (f *replayFilter) reset() {
	f.last = 0
	clear(f.ring[:])
}

func (f *replayFilter) validate(counter, limit uint64) bool {
	if counter >= limit {
		return false
	}
	indexBlock := counter >> replayBlockBitLog
	if counter > f.last {
		current := f.last >> replayBlockBitLog
		diff := indexBlock - current
		if diff > replayRingBlocks {
			diff = replayRingBlocks
		}
		for i := current + 1; i <= current+diff; i++ {
			f.ring[i&replayBlockMask] = 0
		}
		f.last = counter
	} else if f.last-counter > replayWindowSize {
		return false
	}
	indexBlock &= replayBlockMask
	indexBit := counter & replayBitMask
	old := f.ring[indexBlock]
	next := old | (uint64(1) << indexBit)
	f.ring[indexBlock] = next
	return old != next
}
