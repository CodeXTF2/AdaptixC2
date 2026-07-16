package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestTCPSleepIsNoopLikeCXX(t *testing.T) {
	c := newTCPConnector()
	start := time.Now()
	c.Sleep(0, 1, 0, false)
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("tcp sleep waited %s, want no-op", elapsed)
	}
}

func TestTCPSendDataNoFrameReturnsQuicklyLikeCXXSelectPoll(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	c := &tcpConnector{conn: server, connected: true}
	start := time.Now()
	c.sendData(nil)
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("tcp no-data poll took %s, want short availability check", elapsed)
	}
	if c.recv != nil {
		t.Fatalf("unexpected recv frame: %x", c.recv)
	}
	if !c.connected {
		t.Fatal("timeout with no frame should not disconnect")
	}
}

func TestTCPListenSendsBeatThroughSendDataWithoutProfilePrependLikeCXX(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	c := &tcpConnector{
		conn:    server,
		prepend: []byte("PREPEND"),
		beat:    []byte("BEAT"),
	}

	done := make(chan struct{})
	go func() {
		c.listen()
		close(done)
	}()

	var size [4]byte
	if _, err := io.ReadFull(client, size[:]); err != nil {
		t.Fatal(err)
	}
	gotSize := binary.LittleEndian.Uint32(size[:])
	if gotSize != uint32(len(c.beat)) {
		t.Fatalf("frame size = %d, want beat size %d", gotSize, len(c.beat))
	}
	payload := make([]byte, gotSize)
	if _, err := io.ReadFull(client, payload); err != nil {
		t.Fatal(err)
	}
	if string(payload) != "BEAT" {
		t.Fatalf("payload = %q, want beat without prepend", payload)
	}
	response := []byte("RAW")
	binary.LittleEndian.PutUint32(size[:], uint32(len(response)))
	if _, err := client.Write(size[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(response); err != nil {
		t.Fatal(err)
	}
	<-done
	if string(c.recv) != string(response) {
		t.Fatalf("initial response = %q, want raw framed response %q", c.recv, response)
	}
}

func TestTCPConsumeFrameBufferKeepsPartialLengthPrefix(t *testing.T) {
	c := &tcpConnector{frameBuf: []byte{0x03, 0x00}}

	frame, done, fatal := c.consumeFrameBuffer()
	if done || fatal || frame != nil {
		t.Fatalf("partial length prefix produced frame=%q done=%v fatal=%v", frame, done, fatal)
	}
	if got := c.frameBuf; len(got) != 2 || got[0] != 0x03 || got[1] != 0x00 {
		t.Fatalf("partial length prefix was not retained: %x", got)
	}

	c.frameBuf = append(c.frameBuf, 0x00, 0x00, 'O', 'M', 'A')
	frame, done, fatal = c.consumeFrameBuffer()
	if !done || fatal || string(frame) != "OMA" || len(c.frameBuf) != 0 {
		t.Fatalf("completed frame mismatch: frame=%q done=%v fatal=%v remaining=%x", frame, done, fatal, c.frameBuf)
	}
}

func TestTCPConsumeFrameBufferKeepsPartialPayload(t *testing.T) {
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], 5)
	c := &tcpConnector{frameBuf: append(hdr[:], 'O', 'M')}

	frame, done, fatal := c.consumeFrameBuffer()
	if done || fatal || frame != nil {
		t.Fatalf("partial payload produced frame=%q done=%v fatal=%v", frame, done, fatal)
	}
	if string(c.frameBuf[4:]) != "OM" {
		t.Fatalf("partial payload was not retained: %x", c.frameBuf)
	}

	c.frameBuf = append(c.frameBuf, 'T', 'C', 'P')
	frame, done, fatal = c.consumeFrameBuffer()
	if !done || fatal || string(frame) != "OMTCP" || len(c.frameBuf) != 0 {
		t.Fatalf("completed payload mismatch: frame=%q done=%v fatal=%v remaining=%x", frame, done, fatal, c.frameBuf)
	}
}

func TestTCPUpdateSessionKeyRebuildsBeatEnvelopeLikeCXX(t *testing.T) {
	oldKey := bytes.Repeat([]byte{0x11}, 16)
	newKey := bytes.Repeat([]byte{0x22}, 16)
	a := &agent{
		info: agentInfo{AgentID: 0x11223344},
		config: &agentConfig{
			AgentType:    0x0a0c0002,
			ListenerType: 0x01020304,
			Transport:    transportTCP,
		},
		sessionKey: oldKey,
	}
	beat := a.buildBeat()
	c := newTCPConnector()
	if err := c.SetProfile(&agentConfig{TCP: profileTCP{
		Port:       0,
		RSAPublicN: "3233",
		RSAPublicE: "17",
	}}, beat); err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if !bytes.Equal(c.plainBeat[52:68], oldKey) {
		t.Fatalf("initial plain beat key = %x, want %x", c.plainBeat[52:68], oldKey)
	}
	if got := decryptTCPBeatEnvelope(t, c.beat, oldKey); !bytes.Equal(got, beat[4:]) {
		t.Fatalf("initial envelope plain mismatch: got %x want %x", got, beat[4:])
	}
	oldFramedBeat := append([]byte(nil), c.beat...)

	c.UpdateSessionKey(newKey)

	if !bytes.Equal(c.plainBeat[52:68], newKey) {
		t.Fatalf("updated plain beat key = %x, want %x", c.plainBeat[52:68], newKey)
	}
	if binary.LittleEndian.Uint32(c.beat[:4]) != 0x01020304 {
		t.Fatalf("listener prefix changed: %x", c.beat[:4])
	}
	if bytes.Equal(c.beat, oldFramedBeat) {
		t.Fatal("framed beat was not rebuilt")
	}
	wantPlain := append([]byte(nil), beat[4:]...)
	copy(wantPlain[48:64], newKey)
	if got := decryptTCPBeatEnvelope(t, c.beat, newKey); !bytes.Equal(got, wantPlain) {
		t.Fatalf("updated envelope plain mismatch: got %x want %x", got, wantPlain)
	}
}

func decryptTCPBeatEnvelope(t *testing.T, framedBeat []byte, key []byte) []byte {
	t.Helper()
	if len(framedBeat) < 4+5+16 {
		t.Fatalf("framed beat too short: %d", len(framedBeat))
	}
	env := framedBeat[4:]
	if string(env[:2]) != "OM" || env[2] != 1 {
		t.Fatalf("unexpected envelope prefix: %x", env[:5])
	}
	rsaLen := int(env[3])<<8 | int(env[4])
	ivStart := 5
	ivEnd := ivStart + 16
	cipherStart := ivEnd + rsaLen
	if cipherStart > len(env) {
		t.Fatalf("invalid envelope rsa length %d for %d bytes", rsaLen, len(env))
	}
	encrypted := append([]byte(nil), env[ivStart:ivEnd]...)
	encrypted = append(encrypted, env[cipherStart:]...)
	plain, err := aesCBCDecrypt(encrypted, key)
	if err != nil {
		t.Fatal(err)
	}
	return plain
}
