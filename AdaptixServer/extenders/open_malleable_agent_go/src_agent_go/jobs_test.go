package main

import (
	"encoding/binary"
	"testing"
)

func TestCXXPIDObjectTruncatesProcessIDToWORD(t *testing.T) {
	if got := cxxPIDObject(0x12345); got != 0x2345 {
		t.Fatalf("pidObject = %#x, want C++ WORD truncation %#x", got, uint16(0x2345))
	}
}

func TestJobControllerKilledJobPacksFinalFrameBeforeDoneLikeCXX(t *testing.T) {
	j := newJobController()
	j.jobs = append(j.jobs, &processJob{
		jobID:     0x11223344,
		jobType:   jobTypeProcess,
		state:     jobStateKilled,
		pidObject: 0x5566,
		done:      make(chan struct{}),
	})
	out := newWirePacker()

	j.ProcessJobs(out)

	got := out.Bytes()
	if len(got) != 10 ||
		binary.BigEndian.Uint32(got[0:4]) != 0x11223344 ||
		binary.BigEndian.Uint32(got[4:8]) != commandJob ||
		got[8] != jobTypeProcess ||
		got[9] != jobStateKilled {
		t.Fatalf("killed job final frame mismatch: %x", got)
	}
	if len(j.jobs) != 0 {
		t.Fatalf("killed job was not removed: %#v", j.jobs)
	}
}

func TestJobControllerJobsKillDefersProcessKillUntilProcessJobsLikeCXX(t *testing.T) {
	killCalls := 0
	j := newJobController()
	j.jobs = append(j.jobs, &processJob{
		jobID:     0x01020304,
		jobType:   jobTypeProcess,
		state:     jobStateRunning,
		pidObject: 0x0506,
		done:      make(chan struct{}),
		kill: func() error {
			killCalls++
			return nil
		},
	})

	if !j.Kill(0x01020304) {
		t.Fatal("jobs kill did not find job")
	}
	if killCalls != 0 {
		t.Fatalf("jobs kill called process kill immediately, calls=%d", killCalls)
	}
	if len(j.jobs) != 1 || j.jobs[0].state != jobStateKilled {
		t.Fatalf("jobs kill should only mark killed before processing: %#v", j.jobs)
	}

	out := newWirePacker()
	j.ProcessJobs(out)

	if killCalls != 1 {
		t.Fatalf("ProcessJobs kill calls = %d, want 1", killCalls)
	}
	got := out.Bytes()
	if len(got) != 10 ||
		binary.BigEndian.Uint32(got[0:4]) != 0x01020304 ||
		binary.BigEndian.Uint32(got[4:8]) != commandJob ||
		got[8] != jobTypeProcess ||
		got[9] != jobStateKilled {
		t.Fatalf("killed job final frame mismatch: %x", got)
	}
	if len(j.jobs) != 0 {
		t.Fatalf("killed job was not removed: %#v", j.jobs)
	}
}

func TestJobControllerCoalescesAvailableOutputIntoOneFrameLikeCXX(t *testing.T) {
	output := make(chan []byte, 4)
	output <- []byte("abc")
	output <- []byte("def")
	j := newJobController()
	j.jobs = append(j.jobs, &processJob{
		jobID:     0x10203040,
		jobType:   jobTypeProcess,
		state:     jobStateRunning,
		pidObject: 0x5060,
		output:    output,
		done:      make(chan struct{}),
	})
	out := newWirePacker()

	j.ProcessJobs(out)

	got := out.Bytes()
	if len(got) != 20 ||
		binary.BigEndian.Uint32(got[0:4]) != 0x10203040 ||
		binary.BigEndian.Uint32(got[4:8]) != commandJob ||
		got[8] != jobTypeProcess ||
		got[9] != jobStateRunning ||
		binary.BigEndian.Uint32(got[10:14]) != 6 ||
		string(got[14:20]) != "abcdef" {
		t.Fatalf("coalesced output frame mismatch: %x", got)
	}
	if len(j.jobs) != 1 {
		t.Fatalf("running job should remain tracked: %#v", j.jobs)
	}
}

func TestJobControllerCoalescesRemainingOutputBeforeFinalFrameLikeCXX(t *testing.T) {
	output := make(chan []byte, 4)
	output <- []byte("one")
	output <- []byte("two")
	close(output)
	done := make(chan struct{})
	close(done)
	j := newJobController()
	j.jobs = append(j.jobs, &processJob{
		jobID:     0xabcdef01,
		jobType:   jobTypeProcess,
		state:     jobStateRunning,
		pidObject: 0x2222,
		output:    output,
		done:      done,
	})
	out := newWirePacker()

	j.ProcessJobs(out)

	got := out.Bytes()
	if len(got) != 30 ||
		binary.BigEndian.Uint32(got[0:4]) != 0xabcdef01 ||
		binary.BigEndian.Uint32(got[4:8]) != commandJob ||
		got[8] != jobTypeProcess ||
		got[9] != jobStateRunning ||
		binary.BigEndian.Uint32(got[10:14]) != 6 ||
		string(got[14:20]) != "onetwo" ||
		binary.BigEndian.Uint32(got[20:24]) != 0xabcdef01 ||
		binary.BigEndian.Uint32(got[24:28]) != commandJob ||
		got[28] != jobTypeProcess ||
		got[29] != jobStateFinished {
		t.Fatalf("remaining output/final frame mismatch: %x", got)
	}
	if len(j.jobs) != 0 {
		t.Fatalf("finished job should be removed: %#v", j.jobs)
	}
}
