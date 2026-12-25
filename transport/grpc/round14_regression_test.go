package grpc

import (
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"
)

func TestReleaseOwnedKeyAndDisconnectRespectOwnershipGeneration(t *testing.T) {
	cc1, err := grpc.NewClient("passthrough:///r14-gen-1", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("NewClient cc1: %v", err)
	}
	defer cc1.Close()
	cc2, err := grpc.NewClient("passthrough:///r14-gen-2", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("NewClient cc2: %v", err)
	}
	defer cc2.Close()

	key := grpcCCCacheKey{address: "r14-ownership-gen-test"}
	d := &Dialer{disconnectGen: 1}

	meta1 := &clientConnMeta{cc: cc1, owners: map[*Dialer]uint64{d: 0}}
	meta2 := &clientConnMeta{cc: cc2, owners: map[*Dialer]uint64{d: 1}}

	globalCCAccess.Lock()
	if globalCCMap == nil {
		globalCCMap = make(map[grpcCCCacheKey]*clientConnMeta)
	}
	globalCCMap[key] = meta2
	globalCCAccess.Unlock()
	defer func() {
		globalCCAccess.Lock()
		delete(globalCCMap, key)
		globalCCAccess.Unlock()
	}()

	// Scenario 1a: stale DialContext (gen=0, meta1) calls releaseOwnedKey after a
	// newer meta2 (gen=1) replaced the cache entry -> must NOT remove/close meta2.
	d.releaseOwnedKey(key, meta1, 0)
	globalCCAccess.Lock()
	cur := globalCCMap[key]
	globalCCAccess.Unlock()
	if cur != meta2 || cc2.GetState() == connectivity.Shutdown {
		t.Fatalf("stale releaseOwnedKey (meta1, gen=0) evicted or closed newer meta2")
	}

	// Scenario 1b: stale DialContext (gen=0) releases same meta2 whose ownership
	// was already upgraded to gen=1 by a newer DialContext -> must NOT close meta2.
	d.releaseOwnedKey(key, meta2, 0)
	globalCCAccess.Lock()
	cur = globalCCMap[key]
	globalCCAccess.Unlock()
	if cur != meta2 || cc2.GetState() == connectivity.Shutdown {
		t.Fatalf("stale releaseOwnedKey (gen=0) evicted or closed gen=1 owner on meta2")
	}

	// Scenario 2: Disconnect() snapshots oldGen=1, bumps disconnectGen->2, and a
	// concurrent DialContext at gen=2 upgrades meta2.owners[d]=2 before Disconnect
	// acquires globalCCAccess -> Disconnect must NOT close meta2.
	globalCCAccess.Lock()
	addMetaOwnerLocked(meta2, d, 2)
	globalCCAccess.Unlock()
	d.mu.Lock()
	d.disconnectGen = 1
	d.cachedKeys = map[grpcCCCacheKey]struct{}{key: {}}
	d.mu.Unlock()

	if err := d.Disconnect(); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	globalCCAccess.Lock()
	cur = globalCCMap[key]
	gotGen := meta2.owners[d]
	globalCCAccess.Unlock()
	if cur != meta2 || gotGen != 2 || cc2.GetState() == connectivity.Shutdown {
		t.Fatalf("Disconnect (oldGen=1) evicted or closed gen=2 owner on meta2 (cur=%v, gotGen=%d, state=%v)", cur == meta2, gotGen, cc2.GetState())
	}

	// Finally, releasing at matching gen=2 must evict and close meta2.
	d.releaseOwnedKey(key, meta2, 2)
	globalCCAccess.Lock()
	_, stillPresent := globalCCMap[key]
	globalCCAccess.Unlock()
	if stillPresent {
		t.Fatal("releaseOwnedKey at current gen=2 did not remove entry from globalCCMap")
	}
	if cc2.GetState() != connectivity.Shutdown {
		t.Fatalf("cc2 state = %v, want Shutdown", cc2.GetState())
	}
}
