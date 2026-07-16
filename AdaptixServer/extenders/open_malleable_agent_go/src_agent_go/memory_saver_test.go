package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestMemorySaverWritesChunksUntilComplete(t *testing.T) {
	saver := newMemorySaver()
	saver.writeMemoryData(7, 5, []byte("he"))
	saver.writeMemoryData(7, 5, []byte("llo"))

	chunk := saver.chunks[7]
	if chunk == nil {
		t.Fatal("missing chunk")
	}
	if !chunk.complete {
		t.Fatal("chunk was not marked complete")
	}
	if chunk.currentSize != 5 {
		t.Fatalf("currentSize = %d, want 5", chunk.currentSize)
	}
	if string(chunk.buffer) != "hello" {
		t.Fatalf("buffer = %q, want hello", chunk.buffer)
	}
}

func TestMemorySaverOverflowRemainsIncompleteLikeCXX(t *testing.T) {
	saver := newMemorySaver()
	saver.writeMemoryData(7, 3, []byte("he"))
	saver.writeMemoryData(7, 3, []byte("llo"))

	chunk := saver.chunks[7]
	if chunk == nil {
		t.Fatal("overflowing chunk should remain staged like C++")
	}
	if chunk.complete {
		t.Fatal("overflowing chunk should not be complete")
	}
	if chunk.currentSize != 5 {
		t.Fatalf("currentSize = %d, want 5", chunk.currentSize)
	}
	if string(chunk.buffer) != "hel" {
		t.Fatalf("buffer = %q, want truncated hel", chunk.buffer)
	}
}

func TestMemorySaverZeroLengthChunkCompletesLikeCXX(t *testing.T) {
	saver := newMemorySaver()
	saver.writeMemoryData(8, 0, nil)

	chunk := saver.chunks[8]
	if chunk == nil {
		t.Fatal("zero-length chunk should be staged")
	}
	if !chunk.complete {
		t.Fatal("zero-length chunk should complete")
	}
	if chunk.currentSize != 0 || len(chunk.buffer) != 0 {
		t.Fatalf("zero-length chunk state mismatch: %#v", chunk)
	}
}

func TestMemorySaverRemovesChunks(t *testing.T) {
	saver := newMemorySaver()
	saver.writeMemoryData(7, 5, []byte("hello"))
	saver.removeMemoryData(7)

	if _, ok := saver.chunks[7]; ok {
		t.Fatal("chunk should be removed")
	}
}

func TestCommanderSaveMemoryAndUploadLifecycle(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()
	uploadPath := filepath.Join(t.TempDir(), "uploaded.bin")

	saveTask, err := packLittle(uint32(commandSaveMemory), uint32(9), uint32(4), uint32(4), []byte("data"), uint32(101))
	if err != nil {
		t.Fatal(err)
	}
	uploadTask, err := packLittle(uint32(commandUpload), uint32(9), uploadPath, uint32(102))
	if err != nil {
		t.Fatal(err)
	}
	packet := append([]byte{}, saveTask...)
	packet = append(packet, uploadTask...)
	var packetSize [4]byte
	binary.LittleEndian.PutUint32(packetSize[:], uint32(len(packet)))
	packet = append(packetSize[:], packet...)

	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	if _, ok := a.memorySaver.chunks[9]; ok {
		t.Fatal("upload should remove staged memory")
	}
	got := out.Bytes()
	if len(got) != 8 {
		t.Fatalf("response length = %d, want 8: %x", len(got), got)
	}
	if binary.BigEndian.Uint32(got[0:4]) != 102 {
		t.Fatal("upload task id was not returned")
	}
	if binary.BigEndian.Uint32(got[4:8]) != commandUpload {
		t.Fatalf("upload command = %#x, want command upload", binary.BigEndian.Uint32(got[4:8]))
	}
	data, err := os.ReadFile(uploadPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "data" {
		t.Fatalf("uploaded data = %q, want data", data)
	}
}

func TestCommanderUploadMissingMemoryMatchesCXXTaskOnlyResponse(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		active:      true,
	}
	c := &commander{agent: a}
	out := newWirePacker()

	uploadTask, err := packLittle(uint32(commandUpload), uint32(44), "ignored.bin", uint32(103))
	if err != nil {
		t.Fatal(err)
	}
	var packetSize [4]byte
	binary.LittleEndian.PutUint32(packetSize[:], uint32(len(uploadTask)))
	packet := append(packetSize[:], uploadTask...)

	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	got := out.Bytes()
	if len(got) != 4 {
		t.Fatalf("response length = %d, want task id only: %x", len(got), got)
	}
	if binary.BigEndian.Uint32(got[0:4]) != 103 {
		t.Fatalf("task id = %d, want 103", binary.BigEndian.Uint32(got[0:4]))
	}
}

func TestCommanderUploadIncompleteMemoryMatchesCXXNotFoundError(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		active:      true,
	}
	a.memorySaver.writeMemoryData(45, 8, []byte("part"))
	c := &commander{agent: a}
	out := newWirePacker()

	uploadTask, err := packLittle(uint32(commandUpload), uint32(45), "ignored.bin", uint32(104))
	if err != nil {
		t.Fatal(err)
	}
	var packetSize [4]byte
	binary.LittleEndian.PutUint32(packetSize[:], uint32(len(uploadTask)))
	packet := append(packetSize[:], uploadTask...)

	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	if _, ok := a.memorySaver.chunks[45]; ok {
		t.Fatal("incomplete upload should remove staged memory like C++")
	}
	got := out.Bytes()
	if len(got) != 12 ||
		binary.BigEndian.Uint32(got[0:4]) != 104 ||
		binary.BigEndian.Uint32(got[4:8]) != commandError ||
		binary.BigEndian.Uint32(got[8:12]) != 2 {
		t.Fatalf("unexpected incomplete upload response: %x", got)
	}
}

func TestCommanderUploadOverflowingMemoryMatchesCXXIncompleteError(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		active:      true,
	}
	a.memorySaver.writeMemoryData(46, 3, []byte("he"))
	a.memorySaver.writeMemoryData(46, 3, []byte("llo"))
	c := &commander{agent: a}
	out := newWirePacker()

	uploadTask, err := packLittle(uint32(commandUpload), uint32(46), "ignored.bin", uint32(105))
	if err != nil {
		t.Fatal(err)
	}
	var packetSize [4]byte
	binary.LittleEndian.PutUint32(packetSize[:], uint32(len(uploadTask)))
	packet := append(packetSize[:], uploadTask...)

	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	if _, ok := a.memorySaver.chunks[46]; ok {
		t.Fatal("overflowing upload should remove staged memory like C++")
	}
	got := out.Bytes()
	if len(got) != 12 ||
		binary.BigEndian.Uint32(got[0:4]) != 105 ||
		binary.BigEndian.Uint32(got[4:8]) != commandError ||
		binary.BigEndian.Uint32(got[8:12]) != 2 {
		t.Fatalf("unexpected overflowing upload response: %x", got)
	}
}

func TestCommanderUploadZeroLengthMemoryCreatesEmptyFile(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		active:      true,
	}
	a.memorySaver.writeMemoryData(47, 0, nil)
	c := &commander{agent: a}
	out := newWirePacker()
	uploadPath := filepath.Join(t.TempDir(), "empty.bin")

	uploadTask, err := packLittle(uint32(commandUpload), uint32(47), uploadPath, uint32(106))
	if err != nil {
		t.Fatal(err)
	}
	var packetSize [4]byte
	binary.LittleEndian.PutUint32(packetSize[:], uint32(len(uploadTask)))
	packet := append(packetSize[:], uploadTask...)

	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	got := out.Bytes()
	if len(got) != 8 ||
		binary.BigEndian.Uint32(got[0:4]) != 106 ||
		binary.BigEndian.Uint32(got[4:8]) != commandUpload {
		t.Fatalf("unexpected zero-length upload response: %x", got)
	}
	data, err := os.ReadFile(uploadPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 0 {
		t.Fatalf("uploaded file length = %d, want 0", len(data))
	}
}

func TestCommanderUploadExistingPathUsesExclusiveCreateLikeCXX(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		active:      true,
	}
	a.memorySaver.writeMemoryData(48, 4, []byte("data"))
	c := &commander{agent: a}
	out := newWirePacker()
	uploadPath := filepath.Join(t.TempDir(), "exists.bin")
	if err := os.WriteFile(uploadPath, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}

	uploadTask, err := packLittle(uint32(commandUpload), uint32(48), uploadPath, uint32(107))
	if err != nil {
		t.Fatal(err)
	}
	var packetSize [4]byte
	binary.LittleEndian.PutUint32(packetSize[:], uint32(len(uploadTask)))
	packet := append(packetSize[:], uploadTask...)

	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	if _, ok := a.memorySaver.chunks[48]; ok {
		t.Fatal("failed upload should remove staged memory like C++")
	}
	got := out.Bytes()
	if len(got) != 12 ||
		binary.BigEndian.Uint32(got[0:4]) != 107 ||
		binary.BigEndian.Uint32(got[4:8]) != commandError ||
		binary.BigEndian.Uint32(got[8:12]) != errnoExists {
		t.Fatalf("unexpected existing-path upload response: %x", got)
	}
	data, err := os.ReadFile(uploadPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "old" {
		t.Fatalf("existing file was modified: %q", data)
	}
}

func TestCommanderUploadCompletedMemoryWritesDeclaredBytes(t *testing.T) {
	a := &agent{
		config:      &agentConfig{},
		memorySaver: newMemorySaver(),
		active:      true,
	}
	a.memorySaver.writeMemoryData(49, 4, []byte("data"))
	a.memorySaver.writeMemoryData(49, 4, []byte("tail"))
	c := &commander{agent: a}
	out := newWirePacker()
	uploadPath := filepath.Join(t.TempDir(), "declared.bin")

	uploadTask, err := packLittle(uint32(commandUpload), uint32(49), uploadPath, uint32(108))
	if err != nil {
		t.Fatal(err)
	}
	var packetSize [4]byte
	binary.LittleEndian.PutUint32(packetSize[:], uint32(len(uploadTask)))
	packet := append(packetSize[:], uploadTask...)

	c.ProcessCommandTasks(packet, out, &unsupportedConnector{})

	got := out.Bytes()
	if len(got) != 8 ||
		binary.BigEndian.Uint32(got[0:4]) != 108 ||
		binary.BigEndian.Uint32(got[4:8]) != commandUpload {
		t.Fatalf("unexpected completed-memory upload response: %x", got)
	}
	data, err := os.ReadFile(uploadPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "data" {
		t.Fatalf("uploaded data = %q, want declared data only", data)
	}
}
