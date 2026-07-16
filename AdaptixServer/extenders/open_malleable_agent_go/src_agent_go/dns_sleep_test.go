package main

import (
	"testing"
	"time"
)

func TestDNSConnectorSleepUsesBurstAndResetsTrafficTotals(t *testing.T) {
	c := newDNSConnector()
	c.burstEnabled = 1
	c.burstSleep = 1
	c.lastUpTotal = 2048
	c.lastDownTotal = 4096

	start := time.Now()
	c.Sleep(0, 60, 0, false)
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("burst sleep took %s, expected short burst interval", elapsed)
	}
	if c.lastUpTotal != 0 || c.lastDownTotal != 0 {
		t.Fatalf("traffic totals not reset: up=%d down=%d", c.lastUpTotal, c.lastDownTotal)
	}
}

func TestDNSConnectorSleepResetsTrafficTotalsAfterNonBurstWait(t *testing.T) {
	c := newDNSConnector()
	c.lastDownTotal = 2048

	c.Sleep(0, 0, 0, false)
	if c.lastDownTotal != 0 {
		t.Fatalf("traffic totals not reset after non-burst wait: down=%d", c.lastDownTotal)
	}
}

func TestDNSUploadPacingUsesSleepDelayWhenBurstDisabled(t *testing.T) {
	c := newDNSConnector()
	c.sleepDelaySeconds = 2

	if got := c.uploadPacingMillis(); got != 2000 {
		t.Fatalf("upload pacing = %d, want 2000", got)
	}
}

func TestDNSUploadPacingPrefersBurstConfig(t *testing.T) {
	c := newDNSConnector()
	c.burstEnabled = 1
	c.burstSleep = 25
	c.sleepDelaySeconds = 2

	if got := c.uploadPacingMillis(); got != 25 {
		t.Fatalf("upload pacing = %d, want 25", got)
	}
}

func TestDNSIdleForcePollTimer(t *testing.T) {
	c := newDNSConnector()
	c.sleepDelaySeconds = 1
	c.nextForcePollMs = dnsNowMs() - 1

	c.updateForcePollTimer()
	if !c.forcePoll {
		t.Fatal("force poll was not scheduled for idle connector")
	}
	if c.nextForcePollMs <= dnsNowMs() {
		t.Fatalf("next force poll was not advanced: %d", c.nextForcePollMs)
	}
}

func TestDNSIdleForcePollSkipsBusyConnector(t *testing.T) {
	c := newDNSConnector()
	c.nextForcePollMs = dnsNowMs() - 1
	c.hasPendingTasks = true

	c.updateForcePollTimer()
	if c.forcePoll {
		t.Fatal("busy connector should not schedule force poll")
	}
}
