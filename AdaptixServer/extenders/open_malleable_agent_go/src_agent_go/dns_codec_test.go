package main

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestDNSBase32RoundTrip(t *testing.T) {
	plain := []byte("dns payload")
	encoded := dnsBase32Encode(plain)
	decoded := dnsBase32Decode(encoded)
	if !bytes.Equal(decoded, plain) {
		t.Fatalf("base32 round trip mismatch: got %x want %x", decoded, plain)
	}
}

func TestDNSBuildQName(t *testing.T) {
	got := dnsBuildQName("0011223344556677", "hi", 1, 2, "", "example.com.")
	want := "0011223344556677.hi.39913990.39913993.x.example.com"
	if got != want {
		t.Fatalf("qname mismatch: got %q want %q", got, want)
	}
}

func TestDNSQtypeCodeMatchesCXXParser(t *testing.T) {
	tests := map[string]uint16{
		"A":        1,
		"a":        1,
		"AAAA":     28,
		"aaaa":     28,
		"TXT":      16,
		" A":       16,
		"A ":       16,
		"AAAAxxxx": 16,
	}
	for input, want := range tests {
		if got := dnsQtypeCode(input); got != want {
			t.Fatalf("dnsQtypeCode(%q)=%d want %d", input, got, want)
		}
	}
}

func TestDNSBuildDataLabels(t *testing.T) {
	labels, err := dnsBuildDataLabels([]byte("abcdef"), 4)
	if err != nil {
		t.Fatal(err)
	}
	if labels != "MFRG.GZDF.MY" {
		t.Fatalf("labels mismatch: %q", labels)
	}
}

func TestDNSWireQuery(t *testing.T) {
	query, err := dnsBuildWireQuery("a.example.com", "TXT", 0x1234)
	if err != nil {
		t.Fatal(err)
	}
	if len(query) < 12 || query[0] != 0x12 || query[1] != 0x34 {
		t.Fatalf("bad dns query header: %x", query[:min(len(query), 12)])
	}
}

func TestDNSResolverListsMatchCXXCapsAndDefaults(t *testing.T) {
	defaults := parseResolverList("")
	if len(defaults) != 3 || defaults[0] != "8.8.8.8" || defaults[1] != "1.1.1.1" || defaults[2] != "9.9.9.9" {
		t.Fatalf("default resolvers mismatch: %v", defaults)
	}

	var resolvers []string
	for i := 0; i < 20; i++ {
		resolvers = append(resolvers, "192.0.2."+string(rune('A'+i)))
	}
	got := parseResolverList(strings.Join(resolvers, ","))
	if len(got) != 16 {
		t.Fatalf("resolver count = %d, want C++ cap 16", len(got))
	}

	var doh []string
	for i := 0; i < 20; i++ {
		doh = append(doh, "https://dns"+string(rune('a'+i))+".example/query")
	}
	dohGot := parseDohResolverList(strings.Join(doh, ";"))
	if len(dohGot) != 16 {
		t.Fatalf("doh resolver count = %d, want C++ cap 16", len(dohGot))
	}
}

func TestDNSParseWireTXTResponse(t *testing.T) {
	query, err := dnsBuildWireQuery("a.example.com", "TXT", 0x1234)
	if err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 12)
	copy(response[:2], query[:2])
	response[2] = 0x81
	response[3] = 0x80
	binary.BigEndian.PutUint16(response[4:6], 1)
	binary.BigEndian.PutUint16(response[6:8], 1)
	response = append(response, query[12:]...)
	response = append(response, 0xc0, 0x0c)
	response = append(response, 0x00, 0x10, 0x00, 0x01)
	response = append(response, 0x00, 0x00, 0x00, 0x3c)
	txt := []byte("hello")
	binary.BigEndian.PutUint16(make([]byte, 2), uint16(len(txt)+1))
	response = append(response, 0x00, byte(len(txt)+1), byte(len(txt)))
	response = append(response, txt...)
	got, ok := dnsParseWireResponse(response, "TXT")
	if !ok || string(got) != "hello" {
		t.Fatalf("txt parse mismatch: ok=%v got=%q", ok, got)
	}
}

func TestDNSParseTXTDataMatchesCXXResponseBufferLimit(t *testing.T) {
	rdata := make([]byte, 0, 255*17)
	for i := 0; i < 16; i++ {
		rdata = append(rdata, 255)
		rdata = append(rdata, bytes.Repeat([]byte{byte('A' + i)}, 255)...)
	}
	rdata = append(rdata, 255)
	rdata = append(rdata, bytes.Repeat([]byte{'Z'}, 255)...)

	got := dnsParseTXTData(rdata, dnsResponsePayloadCap)
	if len(got) != 4080 {
		t.Fatalf("txt length = %d, want 4080", len(got))
	}
	if bytes.Contains(got, []byte{'Z'}) {
		t.Fatalf("oversized final TXT segment should be skipped like C++")
	}
}

func TestDNSFrameRoundTrip(t *testing.T) {
	plain := bytes.Repeat([]byte("abcdef"), 100)
	frame := dnsBuildFrame(plain)
	got, ok := dnsUnframe(frame, 4096)
	if !ok || !bytes.Equal(got, plain) {
		t.Fatalf("frame round trip mismatch: ok=%v len=%d", ok, len(got))
	}
}
