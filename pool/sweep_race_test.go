package pool

import (
	"sync"
	"testing"
	"time"
)

// TestSweepExpiredConcurrentGrowNoCapRace verifies that sweepExpired reads
// p.cap under p.mu rather than racing with concurrent ring growth in put().
func TestSweepExpiredConcurrentGrowNoCapRace(t *testing.T) {
	const classIdx = 6 // 64 bytes
	p := &classPool{size: classSizes[classIdx], cap: initialRingSize, max: maxBucketCount, mask: initialRingSize - 1}

	var wg sync.WaitGroup
	stop := make(chan struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		now := time.Now().Add(time.Hour)
		for {
			select {
			case <-stop:
				return
			default:
				p.sweepExpired(classIdx, now)
			}
		}
	}()

	for i := 0; i < 400; i++ {
		b := make([]byte, 1<<classIdx)
		p.put(classIdx, &b[0])
	}
	close(stop)
	wg.Wait()
}
