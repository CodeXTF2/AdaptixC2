package main

import (
	"encoding/hex"
	"errors"
)

var embeddedProfile = []byte{}
var embeddedProfileHex = ""

type profileHTTP struct {
	Servers       []string
	Ports         []uint16
	UseSSL        bool
	HTTPMethod    string
	URIs          []string
	Parameter     string
	UserAgents    []string
	HTTPHeaders   string
	AnswerPreSize uint32
	AnswerSize    uint32
	HostHeaders   []string
	RotationMode  uint32
	ProxyType     uint32
	ProxyHost     string
	ProxyPort     uint16
	ProxyUsername string
	ProxyPassword string
	MalleableText string
	RSAPublicN    string
	RSAPublicE    string
}

type profileTCP struct {
	Prepend    []byte
	Port       uint16
	RSAPublicN string
	RSAPublicE string
}

type profileDNS struct {
	Domains      []string
	Resolvers    string
	DohResolvers string
	Qtype        string
	PacketSize   uint32
	LabelSize    uint32
	TTL          uint32
	EncryptKey   []byte
	BurstEnabled uint32
	BurstSleep   uint32
	BurstJitter  uint32
	DNSMode      uint32
	RotationMode uint32
	UserAgent    string
	RSAPublicN   string
	RSAPublicE   string
}

type agentConfig struct {
	AgentType         uint32
	ListenerType      uint32
	EncryptKey        []byte
	SleepDelay        uint32
	JitterDelay       uint32
	KillDate          uint32
	WorkingTime       uint32
	ExitMethod        uint32
	ExitTaskID        uint32
	DownloadChunkSize uint32
	Transport         string
	HTTP              profileHTTP
	TCP               profileTCP
	DNS               profileDNS
}

func (c *agentConfig) rsaPublicKey() (string, string) {
	if c == nil {
		return "", ""
	}
	switch c.Transport {
	case transportHTTP:
		return c.HTTP.RSAPublicN, c.HTTP.RSAPublicE
	case transportTCP:
		return c.TCP.RSAPublicN, c.TCP.RSAPublicE
	case transportDNS:
		return c.DNS.RSAPublicN, c.DNS.RSAPublicE
	default:
		return "", ""
	}
}

func loadConfig(profile []byte, transport string) (*agentConfig, error) {
	if len(profile) == 0 {
		var err error
		profile, err = defaultEmbeddedProfile()
		if err != nil {
			return nil, err
		}
	}
	if len(profile) < 4+16 {
		return nil, errors.New("embedded profile is empty or truncated")
	}
	r := newLittleReader(profile)
	profileSize := int(r.Uint32())
	if profileSize <= 0 || len(profile) < 4+profileSize+16 {
		return nil, errors.New("invalid profile size")
	}
	encrypted := profile[4 : 4+profileSize]
	configKey := profile[4+profileSize : 4+profileSize+16]
	transportKey := configKey
	if len(profile) >= 4+profileSize+32 {
		transportKey = profile[4+profileSize+16 : 4+profileSize+32]
	}
	plain, err := decryptEmbeddedProfile(encrypted, configKey)
	if err != nil {
		return nil, err
	}
	pr := newLittleReader(plain)
	cfg := &agentConfig{
		AgentType:    pr.Uint32(),
		KillDate:     pr.Uint32(),
		WorkingTime:  pr.Uint32(),
		SleepDelay:   pr.Uint32(),
		JitterDelay:  pr.Uint32(),
		Transport:    transport,
		EncryptKey:   append([]byte(nil), transportKey...),
		ExitMethod:   0,
		ExitTaskID:   0,
		ListenerType: pr.Uint32(),
	}
	switch transport {
	case transportHTTP:
		if malleableMode := pr.Uint32(); malleableMode != 0 {
			cfg.HTTP.UseSSL = pr.Uint8() != 0
			count := int(pr.Uint32())
			for i := 0; i < count; i++ {
				cfg.HTTP.Servers = append(cfg.HTTP.Servers, pr.String())
				cfg.HTTP.Ports = append(cfg.HTTP.Ports, uint16(pr.Uint32()))
			}
			hhCount := int(pr.Uint32())
			for i := 0; i < hhCount; i++ {
				cfg.HTTP.HostHeaders = append(cfg.HTTP.HostHeaders, pr.String())
			}
			cfg.HTTP.RotationMode = pr.Uint32()
			cfg.HTTP.ProxyType = pr.Uint32()
			cfg.HTTP.ProxyHost = pr.String()
			cfg.HTTP.ProxyPort = uint16(pr.Uint32())
			cfg.HTTP.ProxyUsername = pr.String()
			cfg.HTTP.ProxyPassword = pr.String()
			cfg.HTTP.MalleableText = pr.String()
			cfg.HTTP.RSAPublicN = pr.String()
			cfg.HTTP.RSAPublicE = pr.String()
		}
		cfg.DownloadChunkSize = 0x19000
	case transportTCP:
		cfg.TCP.Prepend = append([]byte(nil), pr.Bytes()...)
		cfg.TCP.Port = uint16(pr.Uint32())
		cfg.TCP.RSAPublicN = pr.String()
		cfg.TCP.RSAPublicE = pr.String()
		cfg.DownloadChunkSize = 0x19000
	case transportDNS:
		count := int(pr.Uint32())
		for i := 0; i < count; i++ {
			cfg.DNS.Domains = append(cfg.DNS.Domains, pr.String())
		}
		cfg.DNS.Resolvers = pr.String()
		cfg.DNS.DohResolvers = pr.String()
		cfg.DNS.Qtype = pr.String()
		cfg.DNS.PacketSize = pr.Uint32()
		cfg.DNS.LabelSize = pr.Uint32()
		cfg.DNS.TTL = pr.Uint32()
		cfg.DNS.EncryptKey = cfg.EncryptKey
		cfg.DNS.BurstEnabled = pr.Uint32()
		cfg.DNS.BurstSleep = pr.Uint32()
		cfg.DNS.BurstJitter = pr.Uint32()
		cfg.DNS.DNSMode = pr.Uint32()
		cfg.DNS.RotationMode = pr.Uint32()
		cfg.DNS.UserAgent = pr.String()
		cfg.DNS.RSAPublicN = pr.String()
		cfg.DNS.RSAPublicE = pr.String()
		cfg.DownloadChunkSize = 0x8000
	default:
		return nil, errors.New("unknown transport")
	}
	return cfg, nil
}

func defaultEmbeddedProfile() ([]byte, error) {
	if len(embeddedProfile) != 0 {
		return embeddedProfile, nil
	}
	if embeddedProfileHex == "" {
		return nil, errors.New("embedded profile is empty")
	}
	profile, err := hex.DecodeString(embeddedProfileHex)
	if err != nil {
		return nil, err
	}
	return profile, nil
}
