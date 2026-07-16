package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestCollectAgentInfoUsesPortableStdlibMetadata(t *testing.T) {
	info := collectAgentInfo(0x11223344)
	host, err := os.Hostname()
	if err != nil {
		host = ""
	}
	pid := uint16(os.Getpid())

	if info.AgentID != 0x11223344 {
		t.Fatalf("agent id = %#x", info.AgentID)
	}
	if info.PID != pid || info.TID != pid {
		t.Fatalf("pid/tid = %d/%d, want %d", info.PID, info.TID, pid)
	}
	if info.ComputerName != host {
		t.Fatalf("computer name = %q, want %q", info.ComputerName, host)
	}
	if info.ProcessName != filepath.Base(os.Args[0]) {
		t.Fatalf("process name = %q, want %q", info.ProcessName, filepath.Base(os.Args[0]))
	}
	if info.Arch64 != (strconv.IntSize == 64) || info.Sys64 != (strconv.IntSize == 64) {
		t.Fatalf("arch flags = %v/%v, want %v", info.Arch64, info.Sys64, strconv.IntSize == 64)
	}
	if info.Username != "" || info.DomainName != "" || info.InternalIP != 0 || info.BuildNumber != 0 {
		t.Fatalf("excluded metadata should stay neutral: %#v", info)
	}
}

func TestBuildBeatPacksSessionKeyAsLengthPrefixedBytesLikeCXX(t *testing.T) {
	key := bytes.Repeat([]byte{0xab}, 16)
	a := &agent{
		info: agentInfo{
			AgentID:    0x11223344,
			ACP:        65001,
			OEMCP:      65001,
			GMTOffset:  0xfe,
			PID:        0x1020,
			TID:        0x3040,
			Arch64:     true,
			Sys64:      true,
			Elevated:   true,
			IsServer:   true,
			InternalIP: 0x55667788,
		},
		config: &agentConfig{
			AgentType:   0x0a0c0002,
			SleepDelay:  7,
			JitterDelay: 11,
			Transport:   transportHTTP,
		},
		sessionKey: key,
	}

	beat := a.buildBeat()
	if len(beat) != 80 {
		t.Fatalf("beat length = %d, want 80", len(beat))
	}
	if binary.BigEndian.Uint32(beat[44:48]) != 16 {
		t.Fatalf("session key byte-field length = %d, want 16; beat=%x", binary.BigEndian.Uint32(beat[44:48]), beat)
	}
	if !bytes.Equal(beat[48:64], key) {
		t.Fatalf("session key bytes mismatch: %x", beat[48:64])
	}
	if binary.BigEndian.Uint32(beat[64:68]) != 0 {
		t.Fatalf("domain string length offset mismatch: %x", beat[64:68])
	}
}

func TestBuildTCPBeatSessionKeyOffsetIncludesListenerPrefix(t *testing.T) {
	key := bytes.Repeat([]byte{0xcd}, 16)
	a := &agent{
		info: agentInfo{
			AgentID: 0x11223344,
		},
		config: &agentConfig{
			AgentType:    0x0a0c0002,
			ListenerType: 0x01020304,
			Transport:    transportTCP,
		},
		sessionKey: key,
	}

	beat := a.buildBeat()
	if len(beat) != 84 {
		t.Fatalf("tcp beat length = %d, want 84", len(beat))
	}
	if binary.LittleEndian.Uint32(beat[:4]) != 0x01020304 {
		t.Fatalf("listener prefix mismatch: %x", beat[:4])
	}
	if binary.BigEndian.Uint32(beat[48:52]) != 16 {
		t.Fatalf("tcp session key byte-field length = %d, want 16; beat=%x", binary.BigEndian.Uint32(beat[48:52]), beat)
	}
	if !bytes.Equal(beat[52:68], key) {
		t.Fatalf("tcp session key bytes mismatch: %x", beat[52:68])
	}
}
