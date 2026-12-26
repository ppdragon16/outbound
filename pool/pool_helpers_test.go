package pool

import "unsafe"

// bucketMax returns the max number of buffers a size class may retain for the
// current global byte budget.
func bucketMax(size int) int {
	return bucketMaxForBudget(size, poolBudgetTotal.Load())
}

// get pops one newest buffer (LIFO) directly from the L2 ring, or nil if empty.
func (p *classPool) get(class, req int) []byte {
	p.mu.Lock()
	if p.n == 0 {
		p.mu.Unlock()
		return nil
	}
	idx := (p.head + p.n - 1) & p.mask
	ptr := p.ptrs[idx]
	p.ptrs[idx] = nil
	p.putSecs[idx] = 0
	p.n--
	p.l2n.Store(int32(p.n))
	p.syncHeadPutSec()
	releaseCredit(&p.credit, int64(class), p.l2Q)
	p.mu.Unlock()
	markCreditsDirty()
	return unsafe.Slice(ptr, class)[:req]
}

// put appends a single ptr directly to the L2 ring.
func (p *classPool) put(i int, ptr *byte) bool {
	nowSec := coarseSec.Load()
	size := int64(classSizes[i])
	reclaimed := false

	for {
		p.mu.Lock()
		if p.ptrs == nil {
			p.ptrs = make([]*byte, p.cap)
			p.putSecs = make([]int64, p.cap)
		}
		if p.n == p.cap {
			if nowSec-p.putSecs[p.head] > bucketTTLSecs {
				evicted := p.ptrs[p.head]
				p.ptrs[p.head] = ptr
				p.putSecs[p.head] = nowSec
				p.head = (p.head + 1) & p.mask
				p.syncHeadPutSec()
				p.mu.Unlock()
				p.shards[0].demoted.Add(1)
				pools[i].Put(evicted)
				return true
			}
			if p.cap >= p.max {
				p.mu.Unlock()
				return false
			}
			ok, creditDirty := acquireCreditNoReclaim(&p.credit, size, p.l2Q)
			if !ok {
				p.mu.Unlock()
				if !reclaimed {
					reclaimed = true
					if reclaimIdleCredits() > 0 {
						continue
					}
				}
				return false
			}
			p.grow()
			idx := (p.head + p.n) & p.mask
			p.ptrs[idx] = ptr
			p.putSecs[idx] = nowSec
			p.n++
			p.l2n.Store(int32(p.n))
			p.syncHeadPutSec()
			p.mu.Unlock()
			if creditDirty {
				markCreditsDirty()
			}
			return true
		}
		ok, creditDirty := acquireCreditNoReclaim(&p.credit, size, p.l2Q)
		if !ok {
			p.mu.Unlock()
			if !reclaimed {
				reclaimed = true
				if reclaimIdleCredits() > 0 {
					continue
				}
			}
			return false
		}
		idx := (p.head + p.n) & p.mask
		p.ptrs[idx] = ptr
		p.putSecs[idx] = nowSec
		p.n++
		p.l2n.Store(int32(p.n))
		p.syncHeadPutSec()
		p.mu.Unlock()
		if creditDirty {
			markCreditsDirty()
		}
		return true
	}
}
