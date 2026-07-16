package main

import (
	"encoding/binary"
	"os"
	"os/exec"
	"regexp"
	"testing"
	"time"
)

func littleBytes(value []byte) []byte {
	out := make([]byte, 4+len(value))
	binary.LittleEndian.PutUint32(out[:4], uint32(len(value)))
	copy(out[4:], value)
	return out
}

func packetForCommanderTask(t *testing.T, task []byte) []byte {
	t.Helper()
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(task)))
	return append(size[:], task...)
}

var cxxProcessCommandTasksSurface = map[string]uint32{
	"COMMAND_CAT":              commandCat,
	"COMMAND_CD":               commandCD,
	"COMMAND_CP":               commandCopy,
	"COMMAND_DOWNLOAD":         commandDownload,
	"COMMAND_DOWNLOAD_STATE":   commandDownloadState,
	"COMMAND_GETUID":           commandGetUID,
	"COMMAND_HELLOWORLD":       commandHelloWorld,
	"COMMAND_ROTATEKEY":        commandRotateKey,
	"COMMAND_BC_HOSTS":         commandBCHosts,
	"COMMAND_JOBS_LIST":        commandJobList,
	"COMMAND_JOBS_KILL":        commandJobsKill,
	"COMMAND_LINK":             commandLink,
	"COMMAND_LS":               commandLS,
	"COMMAND_MV":               commandMV,
	"COMMAND_MKDIR":            commandMkdir,
	"COMMAND_PIVOT_EXEC":       commandPivotExec,
	"COMMAND_PROFILE":          commandProfile,
	"COMMAND_PS_LIST":          commandPSList,
	"COMMAND_PS_KILL":          commandPSKill,
	"COMMAND_PS_RUN":           commandPSRun,
	"COMMAND_PWD":              commandPWD,
	"COMMAND_RM":               commandRM,
	"COMMAND_SHELL_START":      commandShellStart,
	"COMMAND_SHELL_WRITE":      commandShellWrite,
	"COMMAND_TERMINATE":        commandTerminate,
	"COMMAND_TUNNEL_START_TCP": commandTunnelStartTCP,
	"COMMAND_TUNNEL_START_UDP": commandTunnelStartUDP,
	"COMMAND_TUNNEL_WRITE_TCP": commandTunnelWriteTCP,
	"COMMAND_TUNNEL_WRITE_UDP": commandTunnelWriteUDP,
	"COMMAND_TUNNEL_PAUSE":     commandTunnelPause,
	"COMMAND_TUNNEL_RESUME":    commandTunnelResume,
	"COMMAND_TUNNEL_CLOSE":     commandTunnelClose,
	"COMMAND_TUNNEL_REVERSE":   commandTunnelReverse,
	"COMMAND_UNLINK":           commandUnlink,
	"COMMAND_UPLOAD":           commandUpload,
	"COMMAND_SAVEMEMORY":       commandSaveMemory,
}

func TestCommanderDispatchSurfaceMatchesCXXSwitch(t *testing.T) {
	source, err := os.ReadFile(cxxReferencePath(t, "beacon/Commander.cpp"))
	if err != nil {
		t.Fatal(err)
	}
	header, err := os.ReadFile(cxxReferencePath(t, "beacon/Commander.h"))
	if err != nil {
		t.Fatal(err)
	}

	processCommandTasks := regexp.MustCompile(`(?s)void\s+Commander::ProcessCommandTasks\([^{]*\)\s*\{(.*?)\n\}\n\nvoid\s+Commander::`).FindSubmatch(source)
	if processCommandTasks == nil {
		t.Fatal("could not locate C++ Commander::ProcessCommandTasks body")
	}
	re := regexp.MustCompile(`case\s+(COMMAND_[A-Z0-9_]+):`)
	actual := map[string]uint32{}
	for _, match := range re.FindAllSubmatch(processCommandTasks[1], -1) {
		name := string(match[1])
		value, ok := cxxProcessCommandTasksSurface[name]
		if !ok {
			t.Fatalf("C++ ProcessCommandTasks switch contains %s, but the Go port has not classified it", name)
		}
		actual[name] = value
	}

	for name, value := range cxxProcessCommandTasksSurface {
		if got, ok := actual[name]; !ok {
			t.Fatalf("Go dispatch surface expects %s, but it is not in the C++ ProcessCommandTasks switch", name)
		} else if got != value {
			t.Fatalf("%s value = %d, want %d", name, got, value)
		}
	}
	for name := range actual {
		if _, ok := cxxProcessCommandTasksSurface[name]; !ok {
			t.Fatalf("C++ ProcessCommandTasks switch contains %s, but the Go port has not classified it", name)
		}
	}

	for _, headerOnly := range []string{"COMMAND_SHELL_CLOSE", "COMMAND_SHELL_ACEPT"} {
		if !regexp.MustCompile(`#define\s+` + headerOnly + `\s+`).Match(header) {
			t.Fatalf("expected %s to remain visible in Commander.h", headerOnly)
		}
		if _, ok := actual[headerOnly]; ok {
			t.Fatalf("%s is now dispatched by C++; classify and implement or exclude it in the Go port", headerOnly)
		}
	}
}

func TestCommanderGenericUnsupportedSurfaceIsDocumented(t *testing.T) {
	source, err := os.ReadFile("commander.go")
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`case\s+([^\n:]+):\s*\n\s+c\.cmdUnsupportedWithParsedTask`).FindSubmatch(source)
	if match == nil {
		t.Fatal("could not locate generic unsupported dispatcher case")
	}
	if got, want := string(match[1]), "commandGetUID, commandPSList"; got != want {
		t.Fatalf("generic unsupported dispatcher = %q, want %q; add an explicit handler or update golang_port.md", got, want)
	}
}

func TestCommanderUnknownCommandContinuesLikeCXXDefault(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	unknownTask, err := packLittle(uint32(0xdeadbeef))
	if err != nil {
		t.Fatal(err)
	}
	helloTask, err := packLittle(uint32(commandHelloWorld), uint32(100))
	if err != nil {
		t.Fatal(err)
	}
	packet := append([]byte{}, unknownTask...)
	packet = append(packet, helloTask...)
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(packet)))
	packet = append(size[:], packet...)

	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	got := out.Bytes()
	if len(got) < 8 ||
		binary.BigEndian.Uint32(got[0:4]) != 100 ||
		binary.BigEndian.Uint32(got[4:8]) != commandHelloWorld {
		t.Fatalf("hello task after unknown command was not processed: %x", got)
	}
}

func TestCommanderBeaconConfigHostsNilConnectorMatchesCXXFailure(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(uint32(commandBCHosts), uint32(1), uint32(101))
	if err != nil {
		t.Fatal(err)
	}
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(task)))
	packet := append(size[:], task...)

	c.ProcessCommandTasks(packet, out, nil)

	got := out.Bytes()
	msg := "Hosts command failed: connector is not available\n"
	wantLen := 4 + 4 + 4 + 1 + 4 + len(msg)
	if len(got) != wantLen ||
		binary.BigEndian.Uint32(got[0:4]) != 101 ||
		binary.BigEndian.Uint32(got[4:8]) != commandBCHosts ||
		binary.BigEndian.Uint32(got[8:12]) != 1 ||
		got[12] != 0 ||
		binary.BigEndian.Uint32(got[13:17]) != uint32(len(msg)) ||
		string(got[17:]) != msg {
		t.Fatalf("nil connector host config response mismatch: %x", got)
	}
}

func TestCommanderBeaconConfigHostsUnknownSubcommandChecksNilConnectorFirst(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(uint32(commandBCHosts), uint32(99), uint32(102))
	if err != nil {
		t.Fatal(err)
	}
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(task)))
	packet := append(size[:], task...)

	c.ProcessCommandTasks(packet, out, nil)

	got := out.Bytes()
	msg := "Hosts command failed: connector is not available\n"
	if len(got) < 17 ||
		binary.BigEndian.Uint32(got[0:4]) != 102 ||
		binary.BigEndian.Uint32(got[4:8]) != commandBCHosts ||
		binary.BigEndian.Uint32(got[8:12]) != 99 ||
		got[12] != 0 ||
		binary.BigEndian.Uint32(got[13:17]) != uint32(len(msg)) ||
		string(got[17:]) != msg {
		t.Fatalf("unknown subcommand nil connector response mismatch: %x", got)
	}
}

func TestCommanderHandlesMissingDownloadStateAndContinues(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	downloadStateTask, err := packLittle(
		uint32(commandDownloadState),
		uint32(2),
		uint32(0x99887766),
		uint32(101),
	)
	if err != nil {
		t.Fatal(err)
	}
	helloTask, err := packLittle(uint32(commandHelloWorld), uint32(102))
	if err != nil {
		t.Fatal(err)
	}
	packet := append([]byte{}, downloadStateTask...)
	packet = append(packet, helloTask...)
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(packet)))
	packet = append(size[:], packet...)

	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	got := out.Bytes()
	if len(got) < 8 {
		t.Fatalf("short output: %x", got)
	}
	if binary.BigEndian.Uint32(got[0:4]) != 101 {
		t.Fatalf("first task id = %d, want 101", binary.BigEndian.Uint32(got[0:4]))
	}
	if binary.BigEndian.Uint32(got[4:8]) != commandError {
		t.Fatalf("first command = %#x, want command error", binary.BigEndian.Uint32(got[4:8]))
	}
	foundHello := false
	for i := 0; i+8 <= len(got); i++ {
		if binary.BigEndian.Uint32(got[i:i+4]) == 102 &&
			binary.BigEndian.Uint32(got[i+4:i+8]) == commandHelloWorld {
			foundHello = true
			break
		}
	}
	if !foundHello {
		t.Fatalf("hello task after download state was not processed: %x", got)
	}
}

func TestCommanderJobsKillReturnsNotFoundForEmptyJobTable(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(uint32(commandJobsKill), uint32(0x44332211), uint32(103))
	if err != nil {
		t.Fatal(err)
	}
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(task)))
	packet := append(size[:], task...)
	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	got := out.Bytes()
	if len(got) != 13 {
		t.Fatalf("jobs kill response length = %d, want 13: %x", len(got), got)
	}
	if binary.BigEndian.Uint32(got[0:4]) != 103 ||
		binary.BigEndian.Uint32(got[4:8]) != commandJobsKill ||
		got[8] != 0 ||
		binary.BigEndian.Uint32(got[9:13]) != 0x44332211 {
		t.Fatalf("unexpected jobs kill response: %x", got)
	}
}

func TestCommanderUnsupportedGetUIDUsesCommandErrorFrame(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(uint32(commandGetUID), uint32(104))
	if err != nil {
		t.Fatal(err)
	}
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(task)))
	packet := append(size[:], task...)
	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	got := out.Bytes()
	if len(got) != 12 {
		t.Fatalf("unsupported response length = %d, want 12: %x", len(got), got)
	}
	if binary.BigEndian.Uint32(got[0:4]) != 104 ||
		binary.BigEndian.Uint32(got[4:8]) != commandError ||
		binary.BigEndian.Uint32(got[8:12]) != errnoNotSupported {
		t.Fatalf("unexpected unsupported response: %x", got)
	}
}

func TestCommanderRotateKeyPacksNewKey(t *testing.T) {
	a := &agent{
		pendingSessionKey: make([]byte, 16),
		memorySaver:       newMemorySaver(),
		proxyfire:         newProxyfire(),
		pivotter:          newPivotter(),
		active:            true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(uint32(commandRotateKey), uint32(110))
	if err != nil {
		t.Fatal(err)
	}
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(task)))
	packet := append(size[:], task...)

	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	got := out.Bytes()
	if len(got) != 4+4+4+16 {
		t.Fatalf("rotate-key response length = %d, want %d: %x", len(got), 4+4+4+16, got)
	}
	if binary.BigEndian.Uint32(got[0:4]) != 110 ||
		binary.BigEndian.Uint32(got[4:8]) != commandRotateKey ||
		binary.BigEndian.Uint32(got[8:12]) != 16 {
		t.Fatalf("unexpected rotate-key response prefix: %x", got[:12])
	}
	if !a.hasPendingSessionKey {
		t.Fatal("pending session key was not set")
	}
	if string(a.pendingSessionKey) != string(got[12:28]) {
		t.Fatalf("pending key does not match packed raw key")
	}
}

func TestCommanderLinkNonTCPMatchesCXXNoResponse(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(uint32(commandLink), uint32(99))
	if err != nil {
		t.Fatal(err)
	}
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(task)))
	packet := append(size[:], task...)

	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	if len(out.Bytes()) != 0 {
		t.Fatalf("non-TCP link should not emit a response like C++: %x", out.Bytes())
	}
}

func TestCommanderUnsupportedProcessDiscoveryContinuesPacketParsing(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	psListTask, err := packLittle(uint32(commandPSList), uint32(105))
	if err != nil {
		t.Fatal(err)
	}
	getUIDTask, err := packLittle(uint32(commandGetUID), uint32(106))
	if err != nil {
		t.Fatal(err)
	}
	helloTask, err := packLittle(uint32(commandHelloWorld), uint32(107))
	if err != nil {
		t.Fatal(err)
	}
	packet := append([]byte{}, psListTask...)
	packet = append(packet, getUIDTask...)
	packet = append(packet, helloTask...)
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(packet)))
	packet = append(size[:], packet...)

	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	got := out.Bytes()
	if countCommandErrorFrames(got) != 2 {
		t.Fatalf("expected two unsupported errors before hello: %x", got)
	}
	foundHello := false
	for i := 0; i+8 <= len(got); i++ {
		if binary.BigEndian.Uint32(got[i:i+4]) == 107 &&
			binary.BigEndian.Uint32(got[i+4:i+8]) == commandHelloWorld {
			foundHello = true
			break
		}
	}
	if !foundHello {
		t.Fatalf("hello task after unsupported commands was not processed: %x", got)
	}
}

func TestCommanderHostAddStringUsesCStringPrefix(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	conn := &recordingConnector{}
	out := newWirePacker()

	task, err := packLittle(
		uint32(commandBCHosts),
		uint32(2),
		uint32(0xffffffff),
		littleBytes([]byte("front.example\x00ignored.example")),
		uint32(443),
		uint32(108),
	)
	if err != nil {
		t.Fatal(err)
	}
	c.ProcessCommandTasks(packetForCommanderTask(t, task), out, conn)

	if conn.addHost != "front.example" || conn.addIndex != 0xffffffff || conn.addPort != 443 {
		t.Fatalf("host add args mismatch: host=%q index=%#x port=%d", conn.addHost, conn.addIndex, conn.addPort)
	}
	got := out.Bytes()
	if len(got) < 16 ||
		binary.BigEndian.Uint32(got[0:4]) != 108 ||
		binary.BigEndian.Uint32(got[4:8]) != commandBCHosts ||
		binary.BigEndian.Uint32(got[8:12]) != 2 ||
		got[12] != 1 {
		t.Fatalf("host add response mismatch: %x", got)
	}
}

func TestCommanderPSRunEmptyArgsMatchesCXXEINVAL(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(
		uint32(commandPSRun),
		false,
		false,
		uint32(0),
		littleBytes([]byte("   ")),
		uint32(108),
	)
	if err != nil {
		t.Fatal(err)
	}
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(task)))
	packet := append(size[:], task...)

	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	got := out.Bytes()
	if len(got) != 12 ||
		binary.BigEndian.Uint32(got[0:4]) != 108 ||
		binary.BigEndian.Uint32(got[4:8]) != commandError ||
		binary.BigEndian.Uint32(got[8:12]) != errnoInvalidArg {
		t.Fatalf("ps run empty args response mismatch: %x", got)
	}
}

func TestSpaceDelimitedArgsStopsAtNULLikeCXXCString(t *testing.T) {
	got := spaceDelimitedArgs([]byte("cmd one\x00 two three"))
	if len(got) != 2 || got[0] != "cmd" || got[1] != "one" {
		t.Fatalf("args = %#v, want cmd/one before NUL", got)
	}
}

func TestCommanderPSRunNULOnlyArgsMatchesCXXEINVAL(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(
		uint32(commandPSRun),
		false,
		false,
		uint32(0),
		littleBytes([]byte("\x00ignored")),
		uint32(108),
	)
	if err != nil {
		t.Fatal(err)
	}
	c.ProcessCommandTasks(packetForCommanderTask(t, task), out, &unsupportedConnector{})

	got := out.Bytes()
	if len(got) != 12 ||
		binary.BigEndian.Uint32(got[0:4]) != 108 ||
		binary.BigEndian.Uint32(got[4:8]) != commandError ||
		binary.BigEndian.Uint32(got[8:12]) != errnoInvalidArg {
		t.Fatalf("ps run NUL-only args response mismatch: %x", got)
	}
}

func TestCommanderPSKillStartedProcess(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestPSKillHelperProcess$")
	cmd.Env = append(os.Environ(), "GO_WANT_PSKILL_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(uint32(commandPSKill), uint32(cmd.Process.Pid), uint32(108))
	if err != nil {
		t.Fatal(err)
	}
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(task)))
	packet := append(size[:], task...)

	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	got := out.Bytes()
	if len(got) != 12 ||
		binary.BigEndian.Uint32(got[0:4]) != 108 ||
		binary.BigEndian.Uint32(got[4:8]) != commandPSKill ||
		binary.BigEndian.Uint32(got[8:12]) != uint32(cmd.Process.Pid) {
		t.Fatalf("ps kill response mismatch: %x", got)
	}
}

func TestPSKillHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_PSKILL_HELPER") != "1" {
		return
	}
	time.Sleep(30 * time.Second)
}

func TestCommanderPSRunNonEmptyArgsStartsProcess(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		jober:       newJobController(),
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()
	args := []byte(os.Args[0] + " -test.run=^$")

	task, err := packLittle(
		uint32(commandPSRun),
		false,
		false,
		uint32(0),
		littleBytes(args),
		uint32(109),
	)
	if err != nil {
		t.Fatal(err)
	}
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(task)))
	packet := append(size[:], task...)

	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	got := out.Bytes()
	wantLen := 4 + 4 + 4 + 1 + 4 + len(args)
	if len(got) != wantLen ||
		binary.BigEndian.Uint32(got[0:4]) != 109 ||
		binary.BigEndian.Uint32(got[4:8]) != commandPSRun ||
		got[12] != 0 ||
		binary.BigEndian.Uint32(got[13:17]) != uint32(len(args)) ||
		string(got[17:]) != string(args) {
		t.Fatalf("ps run success response mismatch: %x", got)
	}
	if len(a.jober.jobs) != 1 || a.jober.jobs[0].jobID != 109 || a.jober.jobs[0].jobType != jobTypeProcess {
		t.Fatalf("process job not tracked: %#v", a.jober.jobs)
	}
	if responsePID := binary.BigEndian.Uint32(got[8:12]); responsePID != uint32(a.jober.jobs[0].pidObject) {
		t.Fatalf("ps run response pidObject = %#x, job pidObject = %#x", responsePID, a.jober.jobs[0].pidObject)
	}
}

func TestCommanderProcessJobFinishesWithCXXFrame(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		jober:       newJobController(),
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()
	args := []byte(os.Args[0] + " -test.run=^$")

	task, err := packLittle(
		uint32(commandPSRun),
		false,
		false,
		uint32(0),
		littleBytes(args),
		uint32(110),
	)
	if err != nil {
		t.Fatal(err)
	}
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(task)))
	packet := append(size[:], task...)

	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})
	out.Clear()

	for i := 0; i < 100 && len(a.jober.jobs) > 0; i++ {
		a.jober.ProcessJobs(out)
		if out.Size() > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	got := out.Bytes()
	if len(got) != 10 ||
		binary.BigEndian.Uint32(got[0:4]) != 110 ||
		binary.BigEndian.Uint32(got[4:8]) != commandJob ||
		got[8] != jobTypeProcess ||
		got[9] != jobStateFinished {
		t.Fatalf("process job final frame mismatch: %x", got)
	}
}

func TestCommanderShellStartExcludedMatchesCXXFailureJobFrame(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(uint32(commandShellStart), uint32(0x11223344), "/bin/sh", uint32(109))
	if err != nil {
		t.Fatal(err)
	}
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(task)))
	packet := append(size[:], task...)
	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	got := out.Bytes()
	if len(got) != 14 {
		t.Fatalf("shell start response length = %d: %x", len(got), got)
	}
	if binary.BigEndian.Uint32(got[0:4]) != 0x11223344 ||
		binary.BigEndian.Uint32(got[4:8]) != commandJob ||
		got[8] != jobTypeShell ||
		got[9] != jobStateFinished ||
		binary.BigEndian.Uint32(got[10:14]) != errnoNotSupported {
		t.Fatalf("shell start response mismatch: %x", got)
	}
}

func TestCommanderShellWriteNoResponseAndContinuesPacketParsing(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	shellWriteTask, err := packLittle(uint32(commandShellWrite), uint32(0x11223344), "data", uint32(110))
	if err != nil {
		t.Fatal(err)
	}
	helloTask, err := packLittle(uint32(commandHelloWorld), uint32(111))
	if err != nil {
		t.Fatal(err)
	}
	packet := append([]byte{}, shellWriteTask...)
	packet = append(packet, helloTask...)
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(packet)))
	packet = append(size[:], packet...)

	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	got := out.Bytes()
	if countCommandErrorFrames(got) != 0 {
		t.Fatalf("shell write emitted unexpected error frame: %x", got)
	}
	if len(got) < 8 ||
		binary.BigEndian.Uint32(got[0:4]) != 111 ||
		binary.BigEndian.Uint32(got[4:8]) != commandHelloWorld {
		t.Fatalf("hello task after shell write was not processed first: %x", got)
	}
}

func TestCommanderBeaconConfigHostAddMatchesCXXArgumentOrder(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()
	conn := &recordingConnector{}

	task, err := packLittle(
		uint32(commandBCHosts),
		uint32(2),
		uint32(3),
		"example.test",
		uint32(8443),
		uint32(108),
	)
	if err != nil {
		t.Fatal(err)
	}
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(task)))
	packet := append(size[:], task...)

	c.ProcessCommandTasks(packet, out, conn)

	if conn.addIndex != 3 || conn.addHost != "example.test" || conn.addPort != 8443 {
		t.Fatalf("HostAdd parsed index=%d host=%q port=%d", conn.addIndex, conn.addHost, conn.addPort)
	}
	got := out.Bytes()
	if len(got) < 12 ||
		binary.BigEndian.Uint32(got[0:4]) != 108 ||
		binary.BigEndian.Uint32(got[4:8]) != commandBCHosts ||
		binary.BigEndian.Uint32(got[8:12]) != 2 {
		t.Fatalf("unexpected beacon_config response prefix: %x", got)
	}
}

func TestCommanderProfileCommonSubcommandsMatchCXXFrames(t *testing.T) {
	tests := []struct {
		name       string
		subcommand uint32
		args       []any
		taskID     uint32
		wantValues []uint32
		check      func(t *testing.T, a *agent)
	}{
		{
			name:       "sleep and jitter",
			subcommand: 1,
			args:       []any{uint32(7), uint32(13), uint32(901)},
			taskID:     901,
			wantValues: []uint32{7, 13},
			check: func(t *testing.T, a *agent) {
				if a.config.SleepDelay != 7 || a.config.JitterDelay != 13 {
					t.Fatalf("sleep/jitter not updated: %+v", a.config)
				}
			},
		},
		{
			name:       "download chunk size",
			subcommand: 2,
			args:       []any{uint32(0x22000), uint32(902)},
			taskID:     902,
			wantValues: []uint32{0x22000},
			check: func(t *testing.T, a *agent) {
				if a.config.DownloadChunkSize != 0x22000 || a.downloader == nil || a.downloader.chunkSize != 0x22000 {
					t.Fatalf("download chunk size not updated: cfg=%#x downloader=%#v", a.config.DownloadChunkSize, a.downloader)
				}
			},
		},
		{
			name:       "killdate",
			subcommand: 3,
			args:       []any{uint32(0x01020304), uint32(903)},
			taskID:     903,
			wantValues: []uint32{0x01020304},
			check: func(t *testing.T, a *agent) {
				if a.config.KillDate != 0x01020304 {
					t.Fatalf("killdate not updated: %#x", a.config.KillDate)
				}
			},
		},
		{
			name:       "working time",
			subcommand: 4,
			args:       []any{uint32(0x05060708), uint32(904)},
			taskID:     904,
			wantValues: []uint32{0x05060708},
			check: func(t *testing.T, a *agent) {
				if a.config.WorkingTime != 0x05060708 {
					t.Fatalf("working time not updated: %#x", a.config.WorkingTime)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := &agent{
				config:      &agentConfig{},
				memorySaver: newMemorySaver(),
				proxyfire:   newProxyfire(),
				pivotter:    newPivotter(),
				active:      true,
			}
			c := &commander{agent: a}
			out := newWirePacker()
			values := []any{uint32(commandProfile), tt.subcommand}
			values = append(values, tt.args...)
			task, err := packLittle(values...)
			if err != nil {
				t.Fatal(err)
			}

			c.ProcessCommandTasks(packetForCommanderTask(t, task), out, &unsupportedConnector{})

			got := out.Bytes()
			wantLen := 12 + 4*len(tt.wantValues)
			if len(got) != wantLen ||
				binary.BigEndian.Uint32(got[0:4]) != tt.taskID ||
				binary.BigEndian.Uint32(got[4:8]) != commandProfile ||
				binary.BigEndian.Uint32(got[8:12]) != tt.subcommand {
				t.Fatalf("profile response prefix mismatch: %x", got)
			}
			for i, want := range tt.wantValues {
				off := 12 + i*4
				if gotValue := binary.BigEndian.Uint32(got[off : off+4]); gotValue != want {
					t.Fatalf("profile response value %d = %#x, want %#x; frame=%x", i, gotValue, want, got)
				}
			}
			tt.check(t, a)
		})
	}
}

func TestCommanderProfileBurstUpdatesDNSConnector(t *testing.T) {
	a := &agent{
		config:      &agentConfig{Transport: transportDNS},
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()
	conn := newDNSConnector()

	task, err := packLittle(
		uint32(commandProfile),
		uint32(5),
		uint32(1),
		uint32(25),
		uint32(10),
		uint32(109),
	)
	if err != nil {
		t.Fatal(err)
	}
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(task)))
	packet := append(size[:], task...)

	c.ProcessCommandTasks(packet, out, conn)

	if conn.burstEnabled != 1 || conn.burstSleep != 25 || conn.burstJitter != 10 {
		t.Fatalf("dns burst config not updated: enabled=%d sleep=%d jitter=%d", conn.burstEnabled, conn.burstSleep, conn.burstJitter)
	}
	got := out.Bytes()
	if len(got) != 24 ||
		binary.BigEndian.Uint32(got[0:4]) != 109 ||
		binary.BigEndian.Uint32(got[4:8]) != commandProfile ||
		binary.BigEndian.Uint32(got[8:12]) != 5 ||
		binary.BigEndian.Uint32(got[12:16]) != 1 ||
		binary.BigEndian.Uint32(got[16:20]) != 25 ||
		binary.BigEndian.Uint32(got[20:24]) != 10 {
		t.Fatalf("dns burst set response mismatch: %x", got)
	}
}

func TestCommanderProfileBurstShowMatchesCXXDNSBranch(t *testing.T) {
	a := &agent{
		config: &agentConfig{
			Transport: transportDNS,
			DNS: profileDNS{
				BurstEnabled: 1,
				BurstSleep:   25,
				BurstJitter:  10,
			},
		},
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(uint32(commandProfile), uint32(6), uint32(111))
	if err != nil {
		t.Fatal(err)
	}

	c.ProcessCommandTasks(packetForCommanderTask(t, task), out, newDNSConnector())

	got := out.Bytes()
	if len(got) != 24 ||
		binary.BigEndian.Uint32(got[0:4]) != 111 ||
		binary.BigEndian.Uint32(got[4:8]) != commandProfile ||
		binary.BigEndian.Uint32(got[8:12]) != 6 ||
		binary.BigEndian.Uint32(got[12:16]) != 1 ||
		binary.BigEndian.Uint32(got[16:20]) != 25 ||
		binary.BigEndian.Uint32(got[20:24]) != 10 {
		t.Fatalf("dns burst show response mismatch: %x", got)
	}
}

func TestCommanderProfileBurstNonDNSMatchesCXXCompiledOutBranch(t *testing.T) {
	a := &agent{
		config:      &agentConfig{Transport: transportHTTP},
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(
		uint32(commandProfile),
		uint32(5),
		uint32(1),
		uint32(25),
		uint32(10),
		uint32(110),
	)
	if err != nil {
		t.Fatal(err)
	}
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(task)))
	packet := append(size[:], task...)

	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	if len(out.Bytes()) != 0 {
		t.Fatalf("non-DNS burst profile should not emit a response like C++: %x", out.Bytes())
	}
	if a.config.DNS.BurstEnabled != 0 || a.config.DNS.BurstSleep != 0 || a.config.DNS.BurstJitter != 0 {
		t.Fatalf("non-DNS burst config changed: %+v", a.config.DNS)
	}
}

func TestCommanderTerminateTruncatesExitMethodLikeCXXByteField(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		proxyfire:   newProxyfire(),
		pivotter:    newPivotter(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	task, err := packLittle(
		uint32(commandTerminate),
		uint32(0x1234),
		uint32(0x55667788),
	)
	if err != nil {
		t.Fatal(err)
	}
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(task)))
	packet := append(size[:], task...)

	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	if out.Size() != 0 {
		t.Fatalf("terminate command should not emit immediate output: %x", out.Bytes())
	}
	if a.active {
		t.Fatal("terminate command did not deactivate agent")
	}
	if a.config.ExitMethod != 0x34 || a.config.ExitTaskID != 0x55667788 {
		t.Fatalf("terminate state mismatch: method=%#x task=%#x", a.config.ExitMethod, a.config.ExitTaskID)
	}

	c.Exit(out)
	got := out.Bytes()
	if len(got) != 12 ||
		binary.BigEndian.Uint32(got[0:4]) != 0x55667788 ||
		binary.BigEndian.Uint32(got[4:8]) != commandTerminate ||
		binary.BigEndian.Uint32(got[8:12]) != 0x34 {
		t.Fatalf("terminate exit frame mismatch: %x", got)
	}
}

func countCommandErrorFrames(data []byte) int {
	count := 0
	for i := 4; i+4 <= len(data); i++ {
		if binary.BigEndian.Uint32(data[i:i+4]) == commandError {
			count++
		}
	}
	return count
}

type recordingConnector struct {
	unsupportedConnector
	addIndex uint32
	addHost  string
	addPort  uint16
}

func (c *recordingConnector) HostAdd(index uint32, host string, port uint16, out *wirePacker) bool {
	c.addIndex = index
	c.addHost = host
	c.addPort = port
	packHostMessage(out, true, "ok")
	return true
}
