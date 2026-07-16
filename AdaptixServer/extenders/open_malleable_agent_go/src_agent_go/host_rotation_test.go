package main

import (
	"encoding/binary"
	"strings"
	"testing"
)

func testBeat(agentID uint32) []byte {
	beat := make([]byte, 80)
	binary.BigEndian.PutUint32(beat[4:8], agentID)
	binary.BigEndian.PutUint32(beat[44:48], 16)
	copy(beat[48:64], []byte("0123456789abcdef"))
	return beat
}

func unpackHostMessage(t *testing.T, data []byte) (bool, string) {
	t.Helper()
	if len(data) < 5 {
		t.Fatalf("short host message: %x", data)
	}
	ok := data[0] != 0
	size := int(binary.BigEndian.Uint32(data[1:5]))
	if len(data[5:]) < size {
		t.Fatalf("bad string size")
	}
	return ok, string(data[5 : 5+size])
}

func TestHTTPHostManagement(t *testing.T) {
	c := newHTTPConnector()
	err := c.SetProfile(&agentConfig{HTTP: profileHTTP{
		Servers:      []string{"one.example", "two.example"},
		Ports:        []uint16{443, 8443},
		RotationMode: rotationRoundRobin,
	}}, []byte("beat"))
	if err != nil {
		t.Fatal(err)
	}
	out := newWirePacker()
	c.HostsList(out)
	ok, msg := unpackHostMessage(t, out.Bytes())
	if !ok || !strings.Contains(msg, "one.example:443 (active)") {
		t.Fatalf("unexpected list: ok=%v msg=%q", ok, msg)
	}
	out.Clear()
	c.HostSwitch(1, out)
	ok, msg = unpackHostMessage(t, out.Bytes())
	if !ok || c.serverIndex != 1 || c.rotationMode != rotationFallback || !strings.Contains(msg, "Switched to host 2") {
		t.Fatalf("switch mismatch: ok=%v idx=%d mode=%d msg=%q", ok, c.serverIndex, c.rotationMode, msg)
	}
	out.Clear()
	c.HostRemove(0, out)
	ok, msg = unpackHostMessage(t, out.Bytes())
	if !ok || len(c.servers) != 1 || c.servers[0] != "two.example" || !strings.Contains(msg, "Host removed") {
		t.Fatalf("remove mismatch: ok=%v servers=%v msg=%q", ok, c.servers, msg)
	}
}

func TestHTTPHostsListUsesCXXFixedBufferLimit(t *testing.T) {
	c := &httpConnector{
		rotationMode: rotationRoundRobin,
		servers:      make([]string, 0, 300),
		ports:        make([]uint16, 0, 300),
	}
	for i := 0; i < 300; i++ {
		c.servers = append(c.servers, "very-long-callback-host-name-for-buffer-parity.example")
		c.ports = append(c.ports, uint16(8000+i))
	}
	out := newWirePacker()
	c.HostsList(out)
	ok, msg := unpackHostMessage(t, out.Bytes())
	if !ok {
		t.Fatalf("host list failed: %q", msg)
	}
	if len(msg) >= 4096 {
		t.Fatalf("host list length = %d, want below C++ 4096-byte buffer size", len(msg))
	}
	if strings.Contains(msg, "[300]") {
		t.Fatalf("host list was not truncated like C++ fixed buffer: len=%d", len(msg))
	}
}

func TestDNSHostManagement(t *testing.T) {
	c := newDNSConnector()
	err := c.SetProfile(&agentConfig{DNS: profileDNS{
		Domains:      []string{"Example.COM.", "two.example"},
		Resolvers:    "",
		RotationMode: rotationRandom,
		RSAPublicN:   "3233",
		RSAPublicE:   "17",
	}}, testBeat(0x01020304))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.resolvers) != 3 || c.domains[0] != "example.com" {
		t.Fatalf("profile parse mismatch: resolvers=%v domains=%v", c.resolvers, c.domains)
	}
	out := newWirePacker()
	c.HostSwitch(1, out)
	ok, msg := unpackHostMessage(t, out.Bytes())
	if !ok || !c.pendingDomainSwitch || c.pendingDomainIndex != 1 || !strings.Contains(msg, "scheduled after current exchange") {
		t.Fatalf("switch mismatch: ok=%v pending=%v idx=%d msg=%q", ok, c.pendingDomainSwitch, c.pendingDomainIndex, msg)
	}
	c.hiSent = true
	c.qtype = "TXT"
	c.queryOverride = func(qname string, qtype string) ([]byte, bool) {
		return []byte{0, 0, 0, 0}, true
	}
	c.Exchange(nil, []byte("0123456789abcdef"))
	if c.currentDomainIndex != 1 || c.rotationMode != rotationFallback || c.pendingDomainSwitch {
		t.Fatalf("pending switch not applied: idx=%d mode=%d pending=%v", c.currentDomainIndex, c.rotationMode, c.pendingDomainSwitch)
	}
}

func TestDNSSetProfileRejectsInvalidSessionInputsLikeCXX(t *testing.T) {
	c := newDNSConnector()
	if err := c.SetProfile(&agentConfig{DNS: profileDNS{
		Domains:    []string{"example.com"},
		RSAPublicN: "3233",
		RSAPublicE: "17",
	}}, []byte{0, 0, 0, 0, 1, 2, 3, 4}); err == nil {
		t.Fatal("expected short beat to fail")
	}

	c = newDNSConnector()
	if err := c.SetProfile(&agentConfig{DNS: profileDNS{
		Domains: []string{"example.com"},
	}}, testBeat(0x01020304)); err == nil {
		t.Fatal("expected missing RSA values to fail")
	}
}

func TestParseDohResolver(t *testing.T) {
	host, path, port := parseDohResolver("https://dns.example:8443/query")
	if host != "dns.example" || path != "/query" || port != 8443 {
		t.Fatalf("doh parse mismatch: host=%q path=%q port=%d", host, path, port)
	}
}
