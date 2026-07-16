package main

import (
	"math/rand/v2"
	"time"
)

type connector interface {
	SetProfile(cfg *agentConfig, beat []byte) error
	WaitForConnection() bool
	IsConnected() bool
	Exchange(plain []byte, sessionKey []byte)
	UpdateSessionKey(sessionKey []byte)
	RecvData() []byte
	RecvClear()
	HasPendingOutput() bool
	Sleep(workingSleep uint32, sleepDelay uint32, jitter uint32, hasOutput bool)
	Disconnect()
	Close() error
	HostsList(out *wirePacker) bool
	HostAdd(index uint32, host string, port uint16, out *wirePacker) bool
	HostRemove(index uint32, out *wirePacker) bool
	HostSetMode(mode uint32, out *wirePacker) bool
	HostSwitch(index uint32, out *wirePacker) bool
}

type baseConnector struct{}

func (baseConnector) WaitForConnection() bool { return true }
func (baseConnector) IsConnected() bool       { return true }
func (baseConnector) Disconnect()             {}
func (baseConnector) HasPendingOutput() bool  { return false }
func (baseConnector) Sleep(workingSleep uint32, sleepDelay uint32, jitter uint32, hasOutput bool) {
	if hasOutput {
		return
	}
	waitMask(workingSleep, sleepDelay, jitter)
}
func (baseConnector) HostsList(out *wirePacker) bool {
	packConnectorUnsupported(out, "Hosts command is not supported by this connector\n")
	return true
}
func (baseConnector) HostAdd(index uint32, host string, port uint16, out *wirePacker) bool {
	packConnectorUnsupported(out, "Hosts command is not supported by this connector\n")
	return true
}
func (baseConnector) HostRemove(index uint32, out *wirePacker) bool {
	packConnectorUnsupported(out, "Hosts command is not supported by this connector\n")
	return true
}
func (baseConnector) HostSetMode(mode uint32, out *wirePacker) bool {
	packConnectorUnsupported(out, "Host rotation mode command is not supported by this connector\n")
	return true
}
func (baseConnector) HostSwitch(index uint32, out *wirePacker) bool {
	packConnectorUnsupported(out, "Host switch command is not supported by this connector\n")
	return true
}

func packConnectorUnsupported(out *wirePacker, msg string) {
	if out == nil {
		return
	}
	out.Pack8(0)
	out.PackString(msg)
}

func waitMask(workingSleep uint32, sleepDelay uint32, jitter uint32) {
	maxSleep := waitMaskDurationMillis(workingSleep, sleepDelay, jitter, rand.Uint32)
	time.Sleep(time.Duration(maxSleep) * time.Millisecond)
}

func waitMaskDurationMillis(workingSleep uint32, sleepDelay uint32, jitter uint32, rand32 func() uint32) uint32 {
	var maxSleep uint32
	if workingSleep != 0 {
		maxSleep = workingSleep * 1000
	} else if sleepDelay != 0 {
		maxSleep = sleepDelay * 1000
		if jitter != 0 {
			minTime := maxSleep * jitter / 100
			var delta uint32
			if minTime != 0 {
				delta = rand32() % minTime
			}
			if delta < maxSleep {
				maxSleep -= delta
			}
		}
	}
	return maxSleep
}
