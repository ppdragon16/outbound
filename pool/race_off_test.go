//go:build !race

package pool

// raceDetector reports that this binary was not built with -race.
const raceDetector = false
