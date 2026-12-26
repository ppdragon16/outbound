package bbrv3

import (
	"testing"
	"time"
)

func TestCheckProbeRTTSavesCurrentCwndBeforeEnteringProbeRTT(t *testing.T) {
	now := time.Now()
	b := NewBbr3Sender(DefaultClock{}, 1460)
	b.state = stateProbeBWCruise
	b.cwnd = 30000
	b.priorCwnd = 500000 // stale much larger prior cwnd from an earlier phase
	b.minRtt = 20 * time.Millisecond
	b.probeRttMinDelay = 20 * time.Millisecond
	b.probeRttMinStamp = now.Add(-probeRTTInterval - time.Second)
	b.probeRttExpired = true
	b.idleRestart = false

	b.checkProbeRTT(&rateSample{}, now)

	if b.state != stateProbeRTT {
		t.Fatalf("state = %v, want stateProbeRTT", b.state)
	}
	if b.priorCwnd != 30000 {
		t.Fatalf("priorCwnd = %d, want 30000 (saveCwnd must run before enterProbeRTT)", b.priorCwnd)
	}
}
