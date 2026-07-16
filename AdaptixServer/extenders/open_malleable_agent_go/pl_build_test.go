package main

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	adaptix "github.com/Adaptix-Framework/axc2/v2"
)

func TestEscapedProfileToHex(t *testing.T) {
	got, err := escapedProfileToHex([]byte(`\x00\x01\xab\xCD`))
	if err != nil {
		t.Fatal(err)
	}
	if got != "0001abcd" {
		t.Fatalf("hex mismatch: %q", got)
	}
}

func TestEscapedProfileToHexRejectsInvalidInput(t *testing.T) {
	if _, err := escapedProfileToHex([]byte(`\x00\x0`)); err == nil {
		t.Fatal("expected invalid length error")
	}
	if _, err := escapedProfileToHex([]byte(`\x00zzzz`)); err == nil {
		t.Fatal("expected invalid format error")
	}
	if _, err := escapedProfileToHex([]byte(`\x00\xzz`)); err == nil {
		t.Fatal("expected invalid hex error")
	}
}

func TestBuildPayloadUsesNativeGoBuildCommand(t *testing.T) {
	oldTs := Ts
	oldModuleDir := ModuleDir
	defer func() {
		Ts = oldTs
		ModuleDir = oldModuleDir
	}()
	fake := &fakeBuildTeamserver{payload: []byte("native-go-payload")}
	Ts = fake
	oldRunner := goBuildCommand
	goBuildCommand = fake.RunBuildCommand
	defer func() { goBuildCommand = oldRunner }()
	ModuleDir = prepareMinimalModule(t)

	listener, err := json.Marshal(map[string]any{"protocol": "OpenMalleableDNS"})
	if err != nil {
		t.Fatal(err)
	}
	agentConfig, err := json.Marshal(GenerateConfig{Format: "Executable"})
	if err != nil {
		t.Fatal(err)
	}
	payload, filename, err := (&PluginAgent{}).BuildPayload(adaptix.BuildProfile{
		BuilderId:   "builder-1",
		AgentConfig: string(agentConfig),
		ListenerProfiles: []adaptix.TransportProfile{{
			Profile: listener,
		}},
	}, [][]byte{[]byte(`\x00\x01\xab`)})
	if err != nil {
		t.Fatal(err)
	}
	if filename != "agent" || string(payload) != "native-go-payload" {
		t.Fatalf("payload result mismatch: filename=%q payload=%q", filename, payload)
	}
	if fake.builderID != "builder-1" || filepath.Base(fake.workingDir) != GoAgentDir || fake.workingDir == filepath.Join(ModuleDir, GoAgentDir) || fake.program != "go" {
		t.Fatalf("unexpected build execute target: builder=%q dir=%q program=%q", fake.builderID, fake.workingDir, fake.program)
	}
	if fake.env["GOOS"] != "linux" || fake.env["GOARCH"] != "amd64" || fake.env["CGO_ENABLED"] != "0" || fake.env["GOWORK"] != "off" {
		t.Fatalf("unexpected build env: %#v", fake.env)
	}
	for _, want := range []string{
		"build",
		"-trimpath",
		"-tags",
		"netgo",
		"-ldflags",
		"main.defaultTransport=OpenMalleableDNS",
		"main.embeddedProfileHex=0001ab",
	} {
		if !containsArgFragment(fake.args, want) {
			t.Fatalf("build args missing %q: %v", want, fake.args)
		}
	}
}

func TestBuildPayloadAppliesSelectedGoTarget(t *testing.T) {
	oldTs := Ts
	oldModuleDir := ModuleDir
	defer func() {
		Ts = oldTs
		ModuleDir = oldModuleDir
	}()
	fake := &fakeBuildTeamserver{payload: []byte("windows-x86-payload")}
	Ts = fake
	oldRunner := goBuildCommand
	goBuildCommand = fake.RunBuildCommand
	defer func() { goBuildCommand = oldRunner }()
	ModuleDir = prepareMinimalModule(t)

	listener, err := json.Marshal(map[string]any{"protocol": "OpenMalleableHTTP"})
	if err != nil {
		t.Fatal(err)
	}
	agentConfig, err := json.Marshal(GenerateConfig{Format: "Executable", Os: "windows", Arch: "x86"})
	if err != nil {
		t.Fatal(err)
	}
	payload, filename, err := (&PluginAgent{}).BuildPayload(adaptix.BuildProfile{
		BuilderId:   "builder-windows",
		AgentConfig: string(agentConfig),
		ListenerProfiles: []adaptix.TransportProfile{{
			Profile: listener,
		}},
	}, [][]byte{[]byte(`\x00`)})
	if err != nil {
		t.Fatal(err)
	}
	if filename != "agent.exe" || string(payload) != "windows-x86-payload" {
		t.Fatalf("target payload mismatch: filename=%q payload=%q", filename, payload)
	}
	if fake.env["GOOS"] != "windows" || fake.env["GOARCH"] != "386" || fake.env["CGO_ENABLED"] != "0" || fake.env["GOWORK"] != "off" {
		t.Fatalf("unexpected target env: %#v", fake.env)
	}
}

func TestBuildPayloadAcceptsLegacyELFAlias(t *testing.T) {
	oldTs := Ts
	oldModuleDir := ModuleDir
	defer func() {
		Ts = oldTs
		ModuleDir = oldModuleDir
	}()
	fake := &fakeBuildTeamserver{payload: []byte("native-go-payload")}
	Ts = fake
	oldRunner := goBuildCommand
	goBuildCommand = fake.RunBuildCommand
	defer func() { goBuildCommand = oldRunner }()
	ModuleDir = prepareMinimalModule(t)

	listener, err := json.Marshal(map[string]any{"protocol": "OpenMalleableHTTP"})
	if err != nil {
		t.Fatal(err)
	}
	agentConfig, err := json.Marshal(GenerateConfig{Format: "ELF"})
	if err != nil {
		t.Fatal(err)
	}
	_, filename, err := (&PluginAgent{}).BuildPayload(adaptix.BuildProfile{
		BuilderId:   "builder-1",
		AgentConfig: string(agentConfig),
		ListenerProfiles: []adaptix.TransportProfile{{
			Profile: listener,
		}},
	}, [][]byte{[]byte(`\x00`)})
	if err != nil {
		t.Fatal(err)
	}
	if filename != "agent" {
		t.Fatalf("legacy ELF alias filename = %q, want agent", filename)
	}
}

func TestBuildPayloadCanBuildRealNativeGoPayloadFromCopiedSource(t *testing.T) {
	oldTs := Ts
	oldModuleDir := ModuleDir
	defer func() {
		Ts = oldTs
		ModuleDir = oldModuleDir
	}()
	fake := &fakeBuildTeamserver{runCommand: true}
	Ts = fake
	oldRunner := goBuildCommand
	goBuildCommand = fake.RunBuildCommand
	defer func() { goBuildCommand = oldRunner }()
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	ModuleDir = cwd

	listener, err := json.Marshal(map[string]any{"protocol": "OpenMalleableTCP"})
	if err != nil {
		t.Fatal(err)
	}
	agentConfig, err := json.Marshal(GenerateConfig{Format: "Executable"})
	if err != nil {
		t.Fatal(err)
	}
	payload, filename, err := (&PluginAgent{}).BuildPayload(adaptix.BuildProfile{
		BuilderId:   "builder-real",
		AgentConfig: string(agentConfig),
		ListenerProfiles: []adaptix.TransportProfile{{
			Profile: listener,
		}},
	}, [][]byte{[]byte(`\x00`)})
	if err != nil {
		t.Fatal(err)
	}
	if filename != "agent" || len(payload) == 0 {
		t.Fatalf("real build result mismatch: filename=%q payload_len=%d", filename, len(payload))
	}
	if fake.program != "go" || filepath.Base(fake.workingDir) != GoAgentDir || fake.workingDir == filepath.Join(cwd, GoAgentDir) {
		t.Fatalf("real build did not use temp Go source copy: program=%q dir=%q", fake.program, fake.workingDir)
	}
	if _, err := os.Stat(fake.workingDir); !os.IsNotExist(err) {
		t.Fatalf("temporary build source was not cleaned: stat err=%v", err)
	}
}

func TestBuildPayloadRejectsUnsupportedGoTarget(t *testing.T) {
	oldTs := Ts
	oldModuleDir := ModuleDir
	defer func() {
		Ts = oldTs
		ModuleDir = oldModuleDir
	}()
	Ts = &fakeBuildTeamserver{}
	ModuleDir = prepareMinimalModule(t)

	listener, err := json.Marshal(map[string]any{"protocol": "OpenMalleableDNS"})
	if err != nil {
		t.Fatal(err)
	}
	agentConfig, err := json.Marshal(GenerateConfig{Format: "Executable", Os: "darwin", Arch: "x86"})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = (&PluginAgent{}).BuildPayload(adaptix.BuildProfile{
		BuilderId:   "builder-1",
		AgentConfig: string(agentConfig),
		ListenerProfiles: []adaptix.TransportProfile{{
			Profile: listener,
		}},
	}, [][]byte{[]byte(`\x00`)})
	if err == nil || !strings.Contains(err.Error(), "unsupported Go target darwin/386") {
		t.Fatalf("expected unsupported target rejection, got %v", err)
	}
}

func TestBuildPayloadRejectsSharedObjectFormat(t *testing.T) {
	oldTs := Ts
	oldModuleDir := ModuleDir
	defer func() {
		Ts = oldTs
		ModuleDir = oldModuleDir
	}()
	Ts = &fakeBuildTeamserver{}
	ModuleDir = "module-root"

	listener, err := json.Marshal(map[string]any{"protocol": "OpenMalleableHTTP"})
	if err != nil {
		t.Fatal(err)
	}
	agentConfig, err := json.Marshal(GenerateConfig{Format: "Shared Object"})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = (&PluginAgent{}).BuildPayload(adaptix.BuildProfile{
		BuilderId:   "builder-1",
		AgentConfig: string(agentConfig),
		ListenerProfiles: []adaptix.TransportProfile{{
			Profile: listener,
		}},
	}, [][]byte{[]byte(`\x00`)})
	if err == nil || !strings.Contains(err.Error(), "Shared Object is OS-specific") {
		t.Fatalf("expected shared object rejection, got %v", err)
	}
}

func TestListenerRSAPublicKeyRequiresValid4096BitKey(t *testing.T) {
	modulus := new(big.Int).Lsh(big.NewInt(1), 4095)
	modulus.Add(modulus, big.NewInt(1))
	got, err := listenerRSAPublicKey(map[string]any{
		"rsa_public_key": modulus.String() + ":65537",
	})
	if err != nil {
		t.Fatalf("valid public key rejected: %v", err)
	}
	if got.Modulus != modulus.String() || got.Exponent != "65537" {
		t.Fatalf("public key mismatch: %#v", got)
	}

	for _, publicKey := range []string{"", "not-a-key", "123:65537", modulus.String() + ":2"} {
		if _, err := listenerRSAPublicKey(map[string]any{"rsa_public_key": publicKey}); err == nil {
			t.Fatalf("invalid public key accepted: %q", publicKey)
		}
	}
}

func TestWrapperModuleAvoidsExtraExternalCryptoDependencies(t *testing.T) {
	data, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{
		"golang.org/x/crypto",
		"golang.org/x/sys",
		"golang.org/x/term",
	} {
		if strings.Contains(string(data), forbidden) {
			t.Fatalf("go.mod contains nonessential external dependency %q", forbidden)
		}
	}
}

func TestGetOsVersionMapsGoSessionsToWindowsCommandBucket(t *testing.T) {
	osID, desc := GetOsVersion(0, 0, 0)
	if osID != adaptix.OS_WINDOWS || desc != "Windows" {
		t.Fatalf("Go session OS version = %d/%q, want %d/Windows", osID, desc, adaptix.OS_WINDOWS)
	}

	osID, desc = GetOsVersion(1, 2, 3)
	if osID != adaptix.OS_WINDOWS || desc != "Windows 1.2.3" {
		t.Fatalf("Go session OS version = %d/%q, want %d/Windows 1.2.3", osID, desc, adaptix.OS_WINDOWS)
	}
}

func TestAxScriptDoesNotExposeExcludedOSSpecificCommands(t *testing.T) {
	data, err := os.ReadFile("ax_config.axs")
	if err != nil {
		t.Fatal(err)
	}
	source := string(data)
	for _, forbidden := range []string{
		"Process Browser",
		"open_browser_process",
		"on_processbrowser_list",
		"commands_go",
		"getuid",
		"ps list",
		"ELF",
		"/etc/",
		"/tmp",
		"/usr/",
		"/var/",
		"/opt/",
		"Terminate thread",
		"Terminate process",
		"terminate thread",
		"terminate process",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("ax_config.axs exposes excluded command or browser hook %q", forbidden)
		}
	}
}

func TestCreateCommandRejectsExcludedOSSpecificCommands(t *testing.T) {
	ext := &ExtenderAgent{}
	for _, tc := range []struct {
		name       string
		args       map[string]any
		wantErrMsg string
	}{
		{
			name: "getuid",
			args: map[string]any{
				"command": "getuid",
			},
			wantErrMsg: "getuid is excluded",
		},
		{
			name: "ps list",
			args: map[string]any{
				"command":    "ps",
				"subcommand": "list",
			},
			wantErrMsg: "ps list is excluded",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task, _, err := ext.CreateCommand(adaptix.AgentData{}, tc.args)
			if err == nil || !strings.Contains(err.Error(), tc.wantErrMsg) {
				t.Fatalf("CreateCommand error = %v, want %q", err, tc.wantErrMsg)
			}
			if len(task.Data) != 0 {
				t.Fatalf("excluded command should not pack task data: %x", task.Data)
			}
		})
	}
}

func TestAxScriptRegistersCommandsInRecognizedBuckets(t *testing.T) {
	data, err := os.ReadFile("ax_config.axs")
	if err != nil {
		t.Fatal(err)
	}
	source := string(data)
	if !strings.Contains(source, "commands_windows") {
		t.Fatal("ax_config.axs does not register agent commands under commands_windows")
	}
	if strings.Contains(source, "commands_linux") || strings.Contains(source, "commands_macos") {
		t.Fatal("ax_config.axs should register Go agent commands under commands_windows only")
	}
	if strings.Contains(source, "create_commands_group(\"none\"") {
		t.Fatal("ax_config.axs must not fall back to an empty commands group")
	}
	for _, alias := range []string{
		`listenerText == "dns"`,
		`listenerText == "tcp"`,
		`listenerText.indexOf("dns") >= 0`,
		`listenerText.indexOf("tcp") >= 0`,
	} {
		if !strings.Contains(source, alias) {
			t.Fatalf("ax_config.axs does not normalize listener alias %q", alias)
		}
	}
}

func TestAxScriptConstrainsArchToSupportedGoTargets(t *testing.T) {
	data, err := os.ReadFile("ax_config.axs")
	if err != nil {
		t.Fatal(err)
	}
	source := string(data)
	for _, want := range []string{
		"function syncArchTargets()",
		`targetOS == "darwin"`,
		`targetOS == "dragonfly"`,
		`targetOS == "illumos"`,
		`targetOS == "solaris"`,
		`comboArch.clear()`,
		`comboArch.addItems(["x64"])`,
		`comboArch.addItems(["x64", "x86"])`,
		`form.connect(comboTargetOS, "currentTextChanged"`,
	} {
		if !strings.Contains(source, want) {
			t.Fatalf("ax_config.axs missing supported-target arch UI guard %q", want)
		}
	}
}

func TestAxScriptExamplesMatchGoCommandParser(t *testing.T) {
	data, err := os.ReadFile("ax_config.axs")
	if err != nil {
		t.Fatal(err)
	}
	source := string(data)
	for _, want := range []string{
		`"ps run -o program arg1"`,
		`"beacon_config add www.example.com:443 1"`,
	} {
		if !strings.Contains(source, want) {
			t.Fatalf("ax_config.axs missing parser-aligned example %q", want)
		}
	}
	for _, bad := range []string{
		`"run -o program arg1"`,
		`"beacon_config add www.example.com 1"`,
	} {
		if strings.Contains(source, bad) {
			t.Fatalf("ax_config.axs still contains parser-mismatched example %q", bad)
		}
	}
}

func TestAxScriptTopLevelCommandsHaveHostHandlers(t *testing.T) {
	axData, err := os.ReadFile("ax_config.axs")
	if err != nil {
		t.Fatal(err)
	}
	plData, err := os.ReadFile("pl_main.go")
	if err != nil {
		t.Fatal(err)
	}
	axSource := string(axData)
	plSource := string(plData)

	handled := map[string]bool{}
	caseRe := regexp.MustCompile(`case\s+([^:\n]+):`)
	quotedRe := regexp.MustCompile(`"([^"]+)"`)
	for _, match := range caseRe.FindAllStringSubmatch(plSource, -1) {
		for _, quoted := range quotedRe.FindAllStringSubmatch(match[1], -1) {
			handled[quoted[1]] = true
		}
	}

	preHookOnly := map[string]string{
		"interact": "cmd_interact.setPreHook",
	}

	commandRe := regexp.MustCompile(`let\s+cmd_[A-Za-z0-9_]*\s*=\s*ax\.create_command\("([^"]+)"`)
	matches := commandRe.FindAllStringSubmatch(axSource, -1)
	if len(matches) == 0 {
		t.Fatal("ax_config.axs exposes no top-level commands")
	}
	for _, match := range matches {
		command := match[1]
		if handled[command] {
			continue
		}
		if marker, ok := preHookOnly[command]; ok && strings.Contains(axSource, marker) {
			continue
		}
		t.Fatalf("top-level AxScript command %q has no CreateCommand handler or pre-hook alias", command)
	}
}

func TestHostPluginSharedObjectIsSeparateFromPayloadFormat(t *testing.T) {
	config, err := os.ReadFile("config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(config), `extender_file: "agent_openmalleable_go.so"`) {
		t.Fatal("config.yaml should keep the Adaptix host plugin artifact")
	}

	ax, err := os.ReadFile("ax_config.axs")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(ax), "Shared Object") {
		t.Fatal("Go payload UI must not expose Shared Object output")
	}
	for _, want := range []string{
		`container.put("os"`,
		`comboTargetOS.addItems(["linux", "windows", "darwin", "freebsd", "netbsd", "openbsd", "dragonfly", "illumos", "solaris", "plan9"])`,
		`comboArch.addItems(["x64", "x86"])`,
	} {
		if !strings.Contains(string(ax), want) {
			t.Fatalf("Go payload UI missing %q", want)
		}
	}
}

type fakeBuildTeamserver struct {
	adaptix.Teamserver
	builderID  string
	workingDir string
	program    string
	args       []string
	env        map[string]string
	payload    []byte
	runCommand bool
}

func (f *fakeBuildTeamserver) TsAgentBuildExecute(builderId string, workingDir string, program string, args ...string) error {
	return f.RunBuildCommand(builderId, workingDir, nil, program, args...)
}

func (f *fakeBuildTeamserver) RunBuildCommand(builderId string, workingDir string, env map[string]string, program string, args ...string) error {
	f.builderID = builderId
	f.workingDir = workingDir
	f.program = program
	f.args = append([]string(nil), args...)
	f.env = map[string]string{}
	for key, value := range env {
		f.env[key] = value
	}
	if f.runCommand {
		cmd := exec.Command(program, args...)
		cmd.Dir = workingDir
		cmd.Env = envWithOverrides(os.Environ(), env)
		output, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s: %w", output, err)
		}
		return nil
	}
	outPath, err := buildOutputPath(args)
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, f.payload, 0o600)
}

func containsArgFragment(args []string, fragment string) bool {
	for _, arg := range args {
		if strings.Contains(arg, fragment) {
			return true
		}
	}
	return false
}

func buildOutputPath(args []string) (string, error) {
	for i, arg := range args {
		if arg == "-o" && i+1 < len(args) && args[i+1] != "" {
			return args[i+1], nil
		}
	}
	return "", os.ErrInvalid
}

func prepareMinimalModule(t *testing.T) string {
	t.Helper()
	moduleDir := t.TempDir()
	agentDir := filepath.Join(moduleDir, GoAgentDir)
	if err := os.MkdirAll(agentDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentDir, "go.mod"), []byte("module copied_source\n\ngo 1.25.4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentDir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return moduleDir
}

func (f *fakeBuildTeamserver) TsAgentBuildLog(builderId string, status int, message string) error {
	return nil
}
