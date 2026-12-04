//go:build race

package pool

// raceDetector reports that this binary was built with -race: sync.Pool then
// drops one in four Put calls on the floor, so tests must not assert an exact
// number of retained fallback entries.
const raceDetector = true
