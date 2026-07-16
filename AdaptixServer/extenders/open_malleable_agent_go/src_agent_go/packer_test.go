package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestWirePackerUsesBigEndian(t *testing.T) {
	p := newWirePacker()
	p.Pack32(0x01020304)
	p.Pack16(0x0506)
	p.Pack8(0x07)
	want := []byte{1, 2, 3, 4, 5, 6, 7}
	if !bytes.Equal(p.Bytes(), want) {
		t.Fatalf("wire pack mismatch: got %x want %x", p.Bytes(), want)
	}
}

func TestLittleReaderMatchesTaskFormat(t *testing.T) {
	packed, err := packLittle(uint32(0x01020304), "abc", true)
	if err != nil {
		t.Fatal(err)
	}
	r := newLittleReader(packed)
	if got := r.Uint32(); got != 0x01020304 {
		t.Fatalf("uint32 mismatch: %#x", got)
	}
	if got := r.String(); got != "abc" {
		t.Fatalf("string mismatch: %q", got)
	}
	if got := r.Uint8(); got != 1 {
		t.Fatalf("bool byte mismatch: %d", got)
	}
}

func TestLittleReaderStringTruncatesAtFirstNULLikeCString(t *testing.T) {
	packed, err := packLittle(littleBytes([]byte("abc\x00hidden\x00")), uint32(0x11223344))
	if err != nil {
		t.Fatal(err)
	}
	r := newLittleReader(packed)
	if got := r.String(); got != "abc" {
		t.Fatalf("string = %q, want C-string prefix", got)
	}
	if got := r.Uint32(); got != 0x11223344 {
		t.Fatalf("reader did not consume full byte field, next=%#x", got)
	}
}

func TestLittleReaderZeroLengthBytesConsumesOnlyLength(t *testing.T) {
	var packed []byte
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], 0)
	packed = append(packed, tmp[:]...)
	binary.LittleEndian.PutUint32(tmp[:], 0x11223344)
	packed = append(packed, tmp[:]...)

	r := newLittleReader(packed)
	if got := r.Bytes(); got != nil {
		t.Fatalf("zero-length bytes = %x, want nil", got)
	}
	if r.Pos() != 4 {
		t.Fatalf("reader pos after zero bytes = %d, want 4", r.Pos())
	}
	if got := r.Uint32(); got != 0x11223344 {
		t.Fatalf("next uint32 = %#x, want 0x11223344", got)
	}
}

func TestLittleReaderOversizedBytesConsumesOnlyLength(t *testing.T) {
	var packed []byte
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], 0xffffffff)
	packed = append(packed, tmp[:]...)
	packed = append(packed, 0xaa, 0xbb)

	r := newLittleReader(packed)
	if got := r.Bytes(); got != nil {
		t.Fatalf("oversized bytes = %x, want nil", got)
	}
	if r.Pos() != 4 {
		t.Fatalf("reader pos after oversized bytes = %d, want 4", r.Pos())
	}
	if got := r.Uint8(); got != 0xaa {
		t.Fatalf("next byte = %#x, want 0xaa", got)
	}
}

func TestBuildTCPBeatPrependsListenerTypeLittleEndian(t *testing.T) {
	a := &agent{
		config: &agentConfig{
			AgentType:    0x0a0c0002,
			ListenerType: 0x11223344,
			Transport:    transportTCP,
		},
		sessionKey: bytes.Repeat([]byte{0xaa}, 16),
	}
	beat := a.buildBeat()
	if len(beat) < 4 {
		t.Fatal("short beat")
	}
	if got := binary.LittleEndian.Uint32(beat[:4]); got != 0x11223344 {
		t.Fatalf("listener type mismatch: %#x", got)
	}
}
