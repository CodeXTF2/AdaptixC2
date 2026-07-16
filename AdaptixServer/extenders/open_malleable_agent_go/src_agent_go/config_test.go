package main

import (
	"encoding/binary"
	"testing"
)

func TestDefaultEmbeddedProfileHex(t *testing.T) {
	oldProfile := embeddedProfile
	oldHex := embeddedProfileHex
	defer func() {
		embeddedProfile = oldProfile
		embeddedProfileHex = oldHex
	}()
	embeddedProfile = nil
	embeddedProfileHex = "000102ff"
	got, err := defaultEmbeddedProfile()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 || got[0] != 0 || got[3] != 0xff {
		t.Fatalf("profile decode mismatch: %x", got)
	}
}

func TestLoadHTTPMalleableEmbeddedProfile(t *testing.T) {
	plain, err := packLittle(
		1,          // agent type
		0x20270102, // kill date
		0,          // working time
		7,          // sleep
		13,         // jitter
		0x10203040, // listener watermark
		1,          // malleable mode
		true,
		2,
		"one.example",
		443,
		"two.example",
		8443,
		1,
		"front.example",
		2,
		1,
		"proxy.local",
		8080,
		"proxy-user",
		"proxy-pass",
		`set useragent "UA"; http-get { set uri "/"; client {} server { output { print; } } }`,
		"3233",
		"17",
	)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := packEmbeddedTestProfile(plain)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(profile, transportHTTP)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AgentType != 1 || cfg.KillDate != 0x20270102 || cfg.SleepDelay != 7 || cfg.JitterDelay != 13 || cfg.ListenerType != 0x10203040 {
		t.Fatalf("common config mismatch: %+v", cfg)
	}
	if cfg.ExitMethod != 0 || cfg.ExitTaskID != 0 {
		t.Fatalf("exit defaults mismatch: method=%d task=%d", cfg.ExitMethod, cfg.ExitTaskID)
	}
	if !cfg.HTTP.UseSSL || len(cfg.HTTP.Servers) != 2 || cfg.HTTP.Servers[1] != "two.example" || cfg.HTTP.Ports[1] != 8443 {
		t.Fatalf("server config mismatch: %+v", cfg.HTTP)
	}
	if len(cfg.HTTP.HostHeaders) != 1 || cfg.HTTP.HostHeaders[0] != "front.example" || cfg.HTTP.RotationMode != 2 {
		t.Fatalf("host rotation config mismatch: %+v", cfg.HTTP)
	}
	if cfg.HTTP.ProxyType != 1 || cfg.HTTP.ProxyHost != "proxy.local" || cfg.HTTP.ProxyPort != 8080 || cfg.HTTP.ProxyUsername != "proxy-user" || cfg.HTTP.ProxyPassword != "proxy-pass" {
		t.Fatalf("proxy config mismatch: %+v", cfg.HTTP)
	}
	if cfg.HTTP.MalleableText == "" || cfg.HTTP.RSAPublicN != "3233" || cfg.HTTP.RSAPublicE != "17" || cfg.DownloadChunkSize != 0x19000 {
		t.Fatalf("malleable config mismatch: %+v", cfg.HTTP)
	}
}

func TestLoadHTTPProfileMalleableModeZeroMatchesCurrentCXXEmptyBranch(t *testing.T) {
	plain, err := packLittle(
		1,
		0,
		0,
		5,
		0,
		0x11223344,
		0, // current C++ AgentConfig has no populated legacy HTTP else branch
	)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := packEmbeddedTestProfile(plain)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(profile, transportHTTP)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenerType != 0x11223344 || cfg.DownloadChunkSize != 0x19000 {
		t.Fatalf("common fields mismatch: %+v", cfg)
	}
	if len(cfg.HTTP.Servers) != 0 || cfg.HTTP.MalleableText != "" || cfg.HTTP.HTTPMethod != "" || len(cfg.HTTP.URIs) != 0 {
		t.Fatalf("malleable_mode=0 should leave HTTP profile fields empty: %+v", cfg.HTTP)
	}
}

func TestLoadTCPEmbeddedProfileMatchesCXXFieldOrder(t *testing.T) {
	plain, err := packLittle(
		0x0a0c0002,
		0x01020304,
		0x05060708,
		9,
		10,
		0x11223344,
		littleBytes([]byte("PRE")),
		4444,
		"3233",
		"17",
	)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := packEmbeddedTestProfile(plain)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(profile, transportTCP)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AgentType != 0x0a0c0002 || cfg.KillDate != 0x01020304 || cfg.WorkingTime != 0x05060708 ||
		cfg.SleepDelay != 9 || cfg.JitterDelay != 10 || cfg.ListenerType != 0x11223344 {
		t.Fatalf("common TCP config mismatch: %+v", cfg)
	}
	if string(cfg.TCP.Prepend) != "PRE" || cfg.TCP.Port != 4444 || cfg.TCP.RSAPublicN != "3233" || cfg.TCP.RSAPublicE != "17" {
		t.Fatalf("tcp profile mismatch: %+v", cfg.TCP)
	}
	if cfg.DownloadChunkSize != 0x19000 {
		t.Fatalf("tcp download chunk size = %#x", cfg.DownloadChunkSize)
	}
}

func TestLoadDNSEmbeddedProfileMatchesCXXFieldOrderAndChunkDefault(t *testing.T) {
	plain, err := packLittle(
		0x0a0c0002,
		0,
		0x01020304,
		12,
		13,
		0x55667788,
		2,
		"one.example",
		"two.example",
		"8.8.8.8,1.1.1.1",
		"https://dns.example/query",
		"TXT",
		1234,
		54,
		60,
		1,
		250,
		25,
		3,
		2,
		"DNS-UA",
		"3233",
		"17",
	)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := packEmbeddedTestProfile(plain)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(profile, transportDNS)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AgentType != 0x0a0c0002 || cfg.WorkingTime != 0x01020304 ||
		cfg.SleepDelay != 12 || cfg.JitterDelay != 13 || cfg.ListenerType != 0x55667788 {
		t.Fatalf("common DNS config mismatch: %+v", cfg)
	}
	if len(cfg.DNS.Domains) != 2 || cfg.DNS.Domains[0] != "one.example" || cfg.DNS.Domains[1] != "two.example" ||
		cfg.DNS.Resolvers != "8.8.8.8,1.1.1.1" || cfg.DNS.DohResolvers != "https://dns.example/query" ||
		cfg.DNS.Qtype != "TXT" || cfg.DNS.PacketSize != 1234 || cfg.DNS.LabelSize != 54 || cfg.DNS.TTL != 60 ||
		cfg.DNS.BurstEnabled != 1 || cfg.DNS.BurstSleep != 250 || cfg.DNS.BurstJitter != 25 ||
		cfg.DNS.DNSMode != 3 || cfg.DNS.RotationMode != 2 || cfg.DNS.UserAgent != "DNS-UA" ||
		cfg.DNS.RSAPublicN != "3233" || cfg.DNS.RSAPublicE != "17" {
		t.Fatalf("dns profile mismatch: %+v", cfg.DNS)
	}
	if cfg.DownloadChunkSize != 0x8000 {
		t.Fatalf("dns download chunk size = %#x", cfg.DownloadChunkSize)
	}
	if len(cfg.EncryptKey) != 16 || string(cfg.DNS.EncryptKey) != string(cfg.EncryptKey) {
		t.Fatalf("dns encrypt key not linked to transport key")
	}
}

func packEmbeddedTestProfile(plain []byte) ([]byte, error) {
	configKey := []byte("0123456789abcdef")
	transportKey := []byte("fedcba9876543210")
	encrypted, err := aesCBCEncrypt(plain, configKey)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 4, 4+len(encrypted)+len(configKey)+len(transportKey))
	binary.LittleEndian.PutUint32(out[:4], uint32(len(encrypted)))
	out = append(out, encrypted...)
	out = append(out, configKey...)
	out = append(out, transportKey...)
	return out, nil
}
