package main

import (
	"testing"
	"time"
)

func TestBaseConnectorSleepSkipsWaitWhenOutputPending(t *testing.T) {
	start := time.Now()
	baseConnector{}.Sleep(0, 60, 0, true)
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("base connector slept for %s with output pending", elapsed)
	}
}

func TestWaitMaskDurationUsesWorkingSleep(t *testing.T) {
	got := waitMaskDurationMillis(7, 60, 50, func() uint32 { return 1234 })
	if got != 7000 {
		t.Fatalf("duration = %d, want 7000", got)
	}
}

func TestWaitMaskDurationUsesSleepDelayWithoutJitter(t *testing.T) {
	got := waitMaskDurationMillis(0, 3, 0, func() uint32 { return 1234 })
	if got != 3000 {
		t.Fatalf("duration = %d, want 3000", got)
	}
}

func TestWaitMaskDurationSubtractsJitterDelta(t *testing.T) {
	got := waitMaskDurationMillis(0, 10, 50, func() uint32 { return 1234 })
	if got != 8766 {
		t.Fatalf("duration = %d, want 8766", got)
	}
}
