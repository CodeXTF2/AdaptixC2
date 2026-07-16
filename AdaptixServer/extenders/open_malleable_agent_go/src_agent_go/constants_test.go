package main

import (
	"os"
	"regexp"
	"strconv"
	"testing"
)

func TestWireConstantsMatchCXXHeaders(t *testing.T) {
	defines := readCXXDefines(t,
		cxxReferencePath(t, "beacon/Commander.h"),
		cxxReferencePath(t, "beacon/Downloader.h"),
		cxxReferencePath(t, "beacon/JobsController.h"),
		cxxReferencePath(t, "beacon/Pivotter.h"),
		cxxReferencePath(t, "beacon/Proxyfire.h"),
	)

	want := map[string]uint64{
		"COMMAND_CAT":              uint64(commandCat),
		"COMMAND_CD":               uint64(commandCD),
		"COMMAND_CP":               uint64(commandCopy),
		"COMMAND_DOWNLOAD":         uint64(commandDownload),
		"COMMAND_DOWNLOAD_STATE":   uint64(commandDownloadState),
		"COMMAND_GETUID":           uint64(commandGetUID),
		"COMMAND_HELLOWORLD":       uint64(commandHelloWorld),
		"COMMAND_ROTATEKEY":        uint64(commandRotateKey),
		"COMMAND_BC_HOSTS":         uint64(commandBCHosts),
		"COMMAND_JOBS_LIST":        uint64(commandJobList),
		"COMMAND_JOBS_KILL":        uint64(commandJobsKill),
		"COMMAND_LINK":             uint64(commandLink),
		"COMMAND_LS":               uint64(commandLS),
		"COMMAND_MV":               uint64(commandMV),
		"COMMAND_MKDIR":            uint64(commandMkdir),
		"COMMAND_PIVOT_EXEC":       uint64(commandPivotExec),
		"COMMAND_PROFILE":          uint64(commandProfile),
		"COMMAND_PS_LIST":          uint64(commandPSList),
		"COMMAND_PS_KILL":          uint64(commandPSKill),
		"COMMAND_PS_RUN":           uint64(commandPSRun),
		"COMMAND_PWD":              uint64(commandPWD),
		"COMMAND_RM":               uint64(commandRM),
		"COMMAND_SHELL_START":      uint64(commandShellStart),
		"COMMAND_SHELL_WRITE":      uint64(commandShellWrite),
		"COMMAND_SHELL_CLOSE":      uint64(commandShellClose),
		"COMMAND_SHELL_ACEPT":      uint64(commandShellAccept),
		"COMMAND_TERMINATE":        uint64(commandTerminate),
		"COMMAND_TUNNEL_START_TCP": uint64(commandTunnelStartTCP),
		"COMMAND_TUNNEL_START_UDP": uint64(commandTunnelStartUDP),
		"COMMAND_TUNNEL_WRITE_TCP": uint64(commandTunnelWriteTCP),
		"COMMAND_TUNNEL_WRITE_UDP": uint64(commandTunnelWriteUDP),
		"COMMAND_TUNNEL_CLOSE":     uint64(commandTunnelClose),
		"COMMAND_TUNNEL_REVERSE":   uint64(commandTunnelReverse),
		"COMMAND_TUNNEL_ACCEPT":    uint64(commandTunnelAccept),
		"COMMAND_TUNNEL_PAUSE":     uint64(commandTunnelPause),
		"COMMAND_TUNNEL_RESUME":    uint64(commandTunnelResume),
		"COMMAND_UNLINK":           uint64(commandUnlink),
		"COMMAND_UPLOAD":           uint64(commandUpload),
		"COMMAND_SAVEMEMORY":       uint64(commandSaveMemory),
		"COMMAND_ERROR":            uint64(commandError),
		"COMMAND_JOB":              uint64(commandJob),

		"DOWNLOAD_START":          uint64(downloadStart),
		"DOWNLOAD_CONTINUE":       uint64(downloadContinue),
		"DOWNLOAD_FINISH":         uint64(downloadFinish),
		"DOWNLOAD_STATE_RUNNING":  uint64(downloadStateRunning),
		"DOWNLOAD_STATE_FINISHED": uint64(downloadStateFinished),
		"DOWNLOAD_STATE_CANCELED": uint64(downloadStateCanceled),

		"JOB_TYPE_PROCESS":   uint64(jobTypeProcess),
		"JOB_TYPE_SHELL":     uint64(jobTypeShell),
		"JOB_STATE_RUNNING":  uint64(jobStateRunning),
		"JOB_STATE_FINISHED": uint64(jobStateFinished),
		"JOB_STATE_KILLED":   uint64(jobStateKilled),

		"PIVOT_TYPE_TCP":        uint64(pivotTypeTCP),
		"PIVOT_TYPE_DISCONNECT": uint64(pivotTypeDisconnect),

		"TUNNEL_CREATE_SUCCESS":        uint64(tunnelCreateSuccess),
		"TUNNEL_CREATE_ERROR":          uint64(tunnelCreateError),
		"TUNNEL_STATE_CLOSE":           uint64(tunnelStateClose),
		"TUNNEL_STATE_READY":           uint64(tunnelStateReady),
		"TUNNEL_STATE_CONNECT":         uint64(tunnelStateConnect),
		"TUNNEL_MODE_SEND_TCP":         uint64(tunnelModeSendTCP),
		"TUNNEL_MODE_SEND_UDP":         uint64(tunnelModeSendUDP),
		"TUNNEL_MODE_REVERSE_TCP":      uint64(tunnelModeReverseTCP),
		"TUNNEL_BUFFER_HIGH_WATERMARK": uint64(tunnelBufferHighWatermark),
		"TUNNEL_BUFFER_LOW_WATERMARK":  uint64(tunnelBufferLowWatermark),
		"TUNNEL_BUFFER_HARD_CAP":       uint64(tunnelBufferHardCap),
	}

	for name, got := range want {
		if cxx, ok := defines[name]; !ok {
			t.Fatalf("missing C++ define %s", name)
		} else if got != cxx {
			t.Fatalf("%s = %#x, want C++ %#x", name, got, cxx)
		}
	}
}

func cxxReferencePath(t *testing.T, relative string) string {
	t.Helper()
	candidates := []string{
		"../src_beacon/" + relative,
		"../../open_malleable_agent_linux/src_beacon/" + relative,
	}
	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	t.Fatalf("missing C++ reference fixture %s", relative)
	return ""
}

func readCXXDefines(t *testing.T, paths ...string) map[string]uint64 {
	t.Helper()
	out := map[string]uint64{}
	re := regexp.MustCompile(`(?m)^#define\s+([A-Z0-9_]+)\s+(0x[0-9a-fA-F]+|[0-9]+)\b`)
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range re.FindAllSubmatch(data, -1) {
			value, err := strconv.ParseUint(string(match[2]), 0, 64)
			if err != nil {
				t.Fatalf("%s: invalid define %s=%s: %v", path, match[1], match[2], err)
			}
			out[string(match[1])] = value
		}
	}
	return out
}
