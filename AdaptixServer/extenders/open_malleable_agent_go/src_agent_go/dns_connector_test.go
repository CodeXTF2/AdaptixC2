package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDNSAckAndPutAckHelpers(t *testing.T) {
	ack := dnsBuildAckData(0x11223344, 0x55667788, 0x99aabbcc)
	if binary.BigEndian.Uint32(ack[0:4]) != 0x11223344 ||
		binary.BigEndian.Uint32(ack[4:8]) != 0x55667788 ||
		binary.BigEndian.Uint32(ack[8:12]) != 0x99aabbcc {
		t.Fatalf("ack mismatch: %x", ack)
	}
	next, complete, reset, ok := dnsParsePutAckResponse([]byte{0x03, 0x01, 0x02, 0x03})
	if !ok || next != 0x010203 || !complete || !reset {
		t.Fatalf("put ack mismatch: next=%#x complete=%v reset=%v ok=%v", next, complete, reset, ok)
	}
}

func TestDNSUpdateSessionKeyResetsHIStateLikeCXX(t *testing.T) {
	c := newDNSConnector()
	c.rsaPublicN = "3233"
	c.rsaPublicE = "17"
	c.plainBeat = testBeat(0x11223344)
	c.hiBeat = []byte("old-hi")
	c.hiSent = true
	c.hiOffset = 99
	c.hiRetries = 0

	newKey := []byte("fedcba9876543210")
	c.UpdateSessionKey(newKey)

	if !bytes.Equal(c.plainBeat[48:64], newKey) {
		t.Fatalf("plain beat session key not updated: %x", c.plainBeat[48:64])
	}
	if bytes.Equal(c.hiBeat, []byte("old-hi")) || len(c.hiBeat) == 0 {
		t.Fatalf("hi beat was not rebuilt: %x", c.hiBeat)
	}
	if c.hiOffset != 0 || c.hiSent || c.hiRetries != 3 {
		t.Fatalf("hi state mismatch after key update: offset=%d sent=%v retries=%d", c.hiOffset, c.hiSent, c.hiRetries)
	}
}

func TestDNSProcessDownloadChunkFinalize(t *testing.T) {
	c := newDNSConnector()
	payload := []byte("dns tasks")
	frame := dnsBuildFrame(payload)
	chunk := make([]byte, 8+len(frame))
	binary.BigEndian.PutUint32(chunk[0:4], uint32(len(frame)))
	binary.BigEndian.PutUint32(chunk[4:8], 0)
	copy(chunk[8:], frame)
	if !c.processDownloadChunk(chunk, 0) {
		t.Fatal("chunk rejected")
	}
	if string(c.RecvData()) != string(payload) {
		t.Fatalf("recv mismatch: %q", c.RecvData())
	}
	if c.downAckOffset != uint32(len(frame)) {
		t.Fatalf("ack offset mismatch: %d", c.downAckOffset)
	}
}

func TestDNSOffsetTracking(t *testing.T) {
	c := newDNSConnector()
	c.markOffsetConfirmed(10)
	c.markOffsetConfirmed(10)
	c.markOffsetConfirmed(20)
	if !c.isOffsetConfirmed(10) || !c.isOffsetConfirmed(20) || len(c.confirmedOffsets) != 2 {
		t.Fatalf("confirmed offsets mismatch: %v", c.confirmedOffsets)
	}
	c.resetUploadState()
	if len(c.confirmedOffsets) != 0 || c.lastAckNextExpected != 0 || c.uploadNeedsReset {
		t.Fatalf("reset upload mismatch")
	}
}

func TestDNSExchangeDownload(t *testing.T) {
	key := []byte("0123456789abcdef")
	payload := []byte("dns task data")
	frame := dnsBuildFrame(payload)
	chunk := make([]byte, 8+len(frame))
	binary.BigEndian.PutUint32(chunk[0:4], uint32(len(frame)))
	binary.BigEndian.PutUint32(chunk[4:8], 0)
	copy(chunk[8:], frame)
	encrypted, err := aesCBCEncrypt(chunk, key)
	if err != nil {
		t.Fatal(err)
	}
	c := newDNSConnector()
	c.domains = []string{"example.com"}
	c.qtype = "TXT"
	c.labelSize = dnsDefaultLabelLen
	c.hiSent = true
	c.hasPendingTasks = true
	c.queryOverride = func(qname string, qtype string) ([]byte, bool) {
		if !strings.Contains(qname, ".api.") {
			t.Fatalf("expected api query, got %s", qname)
		}
		return []byte(base64.StdEncoding.EncodeToString(encrypted)), true
	}
	c.Exchange(nil, key)
	if string(c.RecvData()) != string(payload) {
		t.Fatalf("exchange recv mismatch: %q", c.RecvData())
	}
}

func TestDNSExchangeDownloadMultiFragment(t *testing.T) {
	key := []byte("0123456789abcdef")
	payload := make([]byte, 1600)
	for i := range payload {
		payload[i] = byte((i * 37) + 11)
	}
	frame := dnsBuildFrame(payload)
	chunkSize := uint32(83)
	c := newDNSConnector()
	c.domains = []string{"example.com"}
	c.qtype = "TXT"
	c.labelSize = dnsDefaultLabelLen
	c.hiSent = true
	c.hasPendingTasks = true
	apiQueries := 0
	c.queryOverride = func(qname string, qtype string) ([]byte, bool) {
		if !strings.Contains(qname, ".api.") {
			t.Fatalf("expected api query, got %s", qname)
		}
		apiQueries++
		offset := c.downFilled
		if offset >= uint32(len(frame)) {
			return []byte("OK"), true
		}
		end := offset + chunkSize
		if end > uint32(len(frame)) {
			end = uint32(len(frame))
		}
		chunk := make([]byte, 8+int(end-offset))
		binary.BigEndian.PutUint32(chunk[0:4], uint32(len(frame)))
		binary.BigEndian.PutUint32(chunk[4:8], offset)
		copy(chunk[8:], frame[offset:end])
		encrypted, err := aesCBCEncrypt(chunk, key)
		if err != nil {
			t.Fatal(err)
		}
		return []byte(base64.StdEncoding.EncodeToString(encrypted)), true
	}
	for i := 0; i < 50 && len(c.RecvData()) == 0; i++ {
		c.Exchange(nil, key)
	}
	if !bytes.Equal(c.RecvData(), payload) {
		t.Fatalf("multi-fragment recv mismatch: got %d bytes want %d", len(c.RecvData()), len(payload))
	}
	if apiQueries < 2 || c.lastDownTotal != uint32(len(payload)) || c.downAckOffset != uint32(len(frame)) {
		t.Fatalf("download state mismatch: queries=%d lastDown=%d ack=%d frame=%d", apiQueries, c.lastDownTotal, c.downAckOffset, len(frame))
	}
}

func TestDNSExchangeUpload(t *testing.T) {
	key := []byte("0123456789abcdef")
	c := newDNSConnector()
	c.domains = []string{"example.com"}
	c.qtype = "TXT"
	c.labelSize = dnsDefaultLabelLen
	c.hiSent = true
	seenUpload := false
	c.queryOverride = func(qname string, qtype string) ([]byte, bool) {
		if strings.Contains(qname, ".cdn.") {
			seenUpload = true
			return []byte{0x01, 0x00, 0x00, 0x00}, true
		}
		return []byte{0, 0, 0, 0}, true
	}
	c.Exchange([]byte("agent output"), key)
	if !seenUpload || !c.lastQueryOk {
		t.Fatalf("upload was not observed: seen=%v lastQueryOk=%v", seenUpload, c.lastQueryOk)
	}
}

func TestDNSSendUploadMultiFragmentAckProgression(t *testing.T) {
	key := []byte("0123456789abcdef")
	upload := make([]byte, 120)
	for i := range upload {
		upload[i] = byte(i + 1)
	}
	c := newDNSConnector()
	c.sid = "sid"
	c.idx = 7
	c.domains = []string{"example.com"}
	c.qtype = "TXT"
	c.labelSize = dnsDefaultLabelLen
	seen := make(map[uint32][]byte)
	c.queryOverride = func(qname string, qtype string) ([]byte, bool) {
		if !strings.Contains(qname, ".cdn.") {
			t.Fatalf("expected cdn query, got %s", qname)
		}
		plain := decryptUploadFrameFromQName(t, qname, "example.com", key)
		total := binary.BigEndian.Uint32(plain[dnsMetaSize : dnsMetaSize+4])
		offset := binary.BigEndian.Uint32(plain[dnsMetaSize+4 : dnsMetaSize+8])
		chunk := append([]byte(nil), plain[dnsHeaderSize:]...)
		if total != uint32(len(upload)) {
			t.Fatalf("total = %d want %d", total, len(upload))
		}
		seen[offset] = chunk
		next := offset + uint32(len(chunk))
		resp := []byte{0, byte(next >> 16), byte(next >> 8), byte(next)}
		if next >= total {
			resp[0] = 0x01
		}
		return resp, true
	}
	c.sendUpload(upload, key, 40)
	if !c.lastQueryOk || c.lastUpTotal != uint32(len(upload)) {
		t.Fatalf("upload state mismatch: ok=%v lastUp=%d", c.lastQueryOk, c.lastUpTotal)
	}
	var reconstructed []byte
	for offset := uint32(0); offset < uint32(len(upload)); {
		chunk, ok := seen[offset]
		if !ok {
			t.Fatalf("missing chunk at offset %d; seen=%v", offset, seen)
		}
		reconstructed = append(reconstructed, chunk...)
		offset += uint32(len(chunk))
	}
	if !bytes.Equal(reconstructed, upload) {
		t.Fatalf("upload reconstruction mismatch")
	}
	if len(seen) < 2 {
		t.Fatalf("expected multi-fragment upload, saw %d fragment", len(seen))
	}
}

func TestDNSSendUploadMetaDownAckOffsetMatchesCXXPackedStruct(t *testing.T) {
	key := []byte("0123456789abcdef")
	c := newDNSConnector()
	c.sid = "sid"
	c.domains = []string{"example.com"}
	c.qtype = "TXT"
	c.labelSize = dnsDefaultLabelLen
	c.downAckOffset = 0x11223344
	seenUpload := false
	c.queryOverride = func(qname string, qtype string) ([]byte, bool) {
		switch {
		case strings.Contains(qname, ".cdn."):
			plain := decryptUploadFrameFromQName(t, qname, "example.com", key)
			if plain[0] != 1 {
				t.Fatalf("meta version = %d, want 1", plain[0])
			}
			if plain[1]&0x01 == 0 {
				t.Fatalf("meta flags = %#x, missing down ack flag", plain[1])
			}
			if got := binary.LittleEndian.Uint32(plain[4:8]); got != c.downAckOffset {
				t.Fatalf("little-endian down ack offset = %#x, want %#x", got, c.downAckOffset)
			}
			if got := binary.BigEndian.Uint32(plain[4:8]); got == c.downAckOffset {
				t.Fatalf("down ack offset was encoded big-endian: %#x", got)
			}
			seenUpload = true
			return []byte{0x01, 0x00, 0x00, 0x00}, true
		case strings.Contains(qname, ".hb."):
			return []byte{0, 0, 0, 0}, true
		default:
			t.Fatalf("unexpected query: %s", qname)
			return nil, false
		}
	}
	c.sendUpload([]byte("ack-bound output"), key, 64)
	if !seenUpload || !c.lastQueryOk {
		t.Fatalf("upload state mismatch: seen=%v ok=%v", seenUpload, c.lastQueryOk)
	}
}

func TestDNSSendUploadRetryDelayPrecedesRetryQuery(t *testing.T) {
	oldSleep := dnsSleep
	defer func() { dnsSleep = oldSleep }()
	sleeps := 0
	dnsSleep = func(time.Duration) {
		sleeps++
	}

	key := []byte("0123456789abcdef")
	c := newDNSConnector()
	c.sid = "sid"
	c.domains = []string{"example.com"}
	c.qtype = "TXT"
	c.labelSize = dnsDefaultLabelLen
	queries := 0
	c.queryOverride = func(qname string, qtype string) ([]byte, bool) {
		if !strings.Contains(qname, ".cdn.") {
			t.Fatalf("expected cdn query, got %s", qname)
		}
		queries++
		switch queries {
		case 1:
			if sleeps != 0 {
				t.Fatalf("first query had %d sleeps before it", sleeps)
			}
			return nil, false
		case 2:
			if sleeps != 1 {
				t.Fatalf("retry query had %d sleeps before it, want 1", sleeps)
			}
			return []byte{0x01, 0x00, 0x00, 0x00}, true
		default:
			t.Fatalf("unexpected extra query %d", queries)
			return nil, false
		}
	}

	c.sendUpload([]byte("retry once"), key, 64)
	if queries != 2 || sleeps != 1 || !c.lastQueryOk {
		t.Fatalf("retry state mismatch: queries=%d sleeps=%d ok=%v", queries, sleeps, c.lastQueryOk)
	}
}

func TestDNSUploadSessionDataUsesInnerEnvelope(t *testing.T) {
	key := []byte("0123456789abcdef")
	c := newDNSConnector()
	encrypted, err := c.buildUploadSessionData([]byte("agent output"), key)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := aesCBCDecrypt(encrypted, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(plain) < 5 {
		t.Fatalf("short envelope: %x", plain)
	}
	if plain[0] != 0 {
		t.Fatalf("flags = %d, want 0", plain[0])
	}
	if binary.LittleEndian.Uint32(plain[1:5]) != uint32(len("agent output")) {
		t.Fatalf("original size mismatch: %x", plain[1:5])
	}
	if string(plain[5:]) != "agent output" {
		t.Fatalf("payload = %q", plain[5:])
	}
}

func TestDNSPendingUploadRetryAndHasPendingOutput(t *testing.T) {
	key := []byte("0123456789abcdef")
	c := newDNSConnector()
	c.domains = []string{"example.com"}
	c.qtype = "TXT"
	c.labelSize = dnsDefaultLabelLen
	c.hiSent = true
	failUpload := true
	c.queryOverride = func(qname string, qtype string) ([]byte, bool) {
		if strings.Contains(qname, ".cdn.") {
			if failUpload {
				return nil, false
			}
			return []byte{0x01, 0x00, 0x00, 0x00}, true
		}
		return []byte{0, 0, 0, 0}, true
	}

	c.Exchange([]byte("agent output"), key)
	if !c.HasPendingOutput() || len(c.pendingUpload) == 0 || c.uploadBackoffMs != 500 {
		t.Fatalf("pending upload not stored: pending=%v len=%d backoff=%d", c.HasPendingOutput(), len(c.pendingUpload), c.uploadBackoffMs)
	}

	failUpload = false
	c.nextUploadAttemptMs = 0
	c.Exchange(nil, key)
	if c.HasPendingOutput() || len(c.pendingUpload) != 0 || c.uploadBackoffMs != 0 {
		t.Fatalf("pending upload not cleared: pending=%v len=%d backoff=%d", c.HasPendingOutput(), len(c.pendingUpload), c.uploadBackoffMs)
	}
}

func TestDNSExchangeDecryptsInnerTaskResponse(t *testing.T) {
	key := []byte("0123456789abcdef")
	taskPayload, err := packLittle(uint32(commandHelloWorld), uint32(99))
	if err != nil {
		t.Fatal(err)
	}
	packetSize := make([]byte, 4)
	binary.LittleEndian.PutUint32(packetSize, uint32(len(taskPayload)))
	taskBuffer := append(packetSize, taskPayload...)
	inner, err := aesCBCEncrypt(taskBuffer, key)
	if err != nil {
		t.Fatal(err)
	}
	frame := dnsBuildFrame(inner)
	chunk := make([]byte, 8+len(frame))
	binary.BigEndian.PutUint32(chunk[0:4], uint32(len(frame)))
	binary.BigEndian.PutUint32(chunk[4:8], 0)
	copy(chunk[8:], frame)
	encryptedChunk, err := aesCBCEncrypt(chunk, key)
	if err != nil {
		t.Fatal(err)
	}
	c := newDNSConnector()
	c.domains = []string{"example.com"}
	c.qtype = "TXT"
	c.labelSize = dnsDefaultLabelLen
	c.hiSent = true
	c.hasPendingTasks = true
	c.queryOverride = func(qname string, qtype string) ([]byte, bool) {
		if strings.Contains(qname, ".api.") {
			return []byte(base64.StdEncoding.EncodeToString(encryptedChunk)), true
		}
		return []byte{0, 0, 0, 0}, true
	}

	c.Exchange(nil, key)
	if string(c.RecvData()) != string(taskBuffer) {
		t.Fatalf("recv mismatch: got %x want %x", c.RecvData(), taskBuffer)
	}
}

func TestDNSQueryUDPWithRotation(t *testing.T) {
	queryResult := []byte("udp-ok")
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 2048)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		resp := buildTestDNSResponse(buf[:n], "TXT", queryResult)
		_, _ = pc.WriteTo(resp, addr)
	}()
	_, port, err := net.SplitHostPort(pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	c := newDNSConnector()
	out, ok := c.querySingleAddress("a.example.com", net.JoinHostPort("127.0.0.1", port), "TXT")
	if !ok || string(out) != string(queryResult) {
		t.Fatalf("udp query mismatch: ok=%v out=%q", ok, out)
	}
}

func TestDNSQueryUDPRejectsQueriesPastCXXBuffer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	serverHit := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		buf := make([]byte, 2048)
		if _, _, err := pc.ReadFrom(buf); err == nil {
			serverHit <- struct{}{}
		}
	}()
	_, port, err := net.SplitHostPort(pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	longLabels := strings.Repeat("aaaaaaaaaa.", 400) + "example.com"
	c := newDNSConnector()
	out, ok := c.querySingleAddress(longLabels, net.JoinHostPort("127.0.0.1", port), "TXT")
	if ok || len(out) != 0 {
		t.Fatalf("oversized UDP query succeeded: ok=%v out=%x", ok, out)
	}
	<-done
	select {
	case <-serverHit:
		t.Fatal("oversized UDP query reached server")
	default:
	}
}

func TestDNSResolverFailureBackoffUsesSleepDelayClamp(t *testing.T) {
	c := newDNSConnector()
	c.resolverFailCount = []uint32{1}
	c.resolverDisabled = []uint32{0}
	c.sleepDelaySeconds = 2
	before := dnsNowMs()
	c.markResolverFailure(0, false)
	if c.resolverFailCount[0] != 0 {
		t.Fatalf("failure count not reset")
	}
	if c.resolverDisabled[0] < before+5000 || c.resolverDisabled[0] > before+5000+0x0fff+100 {
		t.Fatalf("resolver disabled outside 5s clamp window: got delta %d", c.resolverDisabled[0]-before)
	}

	c.resolverFailCount[0] = 1
	c.resolverDisabled[0] = 0
	c.sleepDelaySeconds = 20
	before = dnsNowMs()
	c.markResolverFailure(0, false)
	if c.resolverDisabled[0] < before+30000 || c.resolverDisabled[0] > before+30000+0x0fff+100 {
		t.Fatalf("resolver disabled outside 30s clamp window: got delta %d", c.resolverDisabled[0]-before)
	}
}

func TestDNSDoHResolverFailureBackoffUsesSleepDelayClamp(t *testing.T) {
	c := newDNSConnector()
	c.dohFailCount = []uint32{1}
	c.dohDisabled = []uint32{0}
	c.sleepDelaySeconds = 5
	before := dnsNowMs()
	c.markResolverFailure(0, true)
	if c.dohFailCount[0] != 0 {
		t.Fatalf("doh failure count not reset")
	}
	if c.dohDisabled[0] < before+10000 || c.dohDisabled[0] > before+10000+0x0fff+100 {
		t.Fatalf("doh resolver disabled outside sleep-delay window: got delta %d", c.dohDisabled[0]-before)
	}
}

func TestDNSQueryDoH(t *testing.T) {
	queryResult := []byte("doh-ok")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dns-query" || r.Method != http.MethodPost {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		body := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildTestDNSResponse(body, "TXT", queryResult))
	}))
	defer server.Close()
	u := strings.TrimPrefix(server.URL, "https://")
	host, portText, err := net.SplitHostPort(u)
	if err != nil {
		t.Fatal(err)
	}
	var port uint16
	_, err = fmt.Sscanf(portText, "%d", &port)
	if err != nil {
		t.Fatal(err)
	}
	c := newDNSConnector()
	out, ok := c.queryDoH("a.example.com", dohResolverInfo{Host: host, Port: port, Path: "/dns-query"}, "TXT")
	if !ok || string(out) != string(queryResult) {
		t.Fatalf("doh query mismatch: ok=%v out=%q", ok, out)
	}
}

func TestDNSQueryDoHUsesProfileUserAgent(t *testing.T) {
	queryResult := []byte("doh-ok")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "ProfileDNSUA" {
			t.Fatalf("user agent = %q", r.UserAgent())
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildTestDNSResponse(body, "TXT", queryResult))
	}))
	defer server.Close()
	u := strings.TrimPrefix(server.URL, "https://")
	host, portText, err := net.SplitHostPort(u)
	if err != nil {
		t.Fatal(err)
	}
	var port uint16
	_, err = fmt.Sscanf(portText, "%d", &port)
	if err != nil {
		t.Fatal(err)
	}
	c := newDNSConnector()
	c.userAgent = "ProfileDNSUA"
	out, ok := c.queryDoH("a.example.com", dohResolverInfo{Host: host, Port: port, Path: "/dns-query"}, "TXT")
	if !ok || string(out) != string(queryResult) {
		t.Fatalf("doh query mismatch: ok=%v out=%q", ok, out)
	}
}

func TestDNSQueryDoHSuppressesDefaultGoUserAgent(t *testing.T) {
	queryResult := []byte("doh-ok")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "" {
			t.Fatalf("user agent = %q", r.UserAgent())
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildTestDNSResponse(body, "TXT", queryResult))
	}))
	defer server.Close()
	u := strings.TrimPrefix(server.URL, "https://")
	host, portText, err := net.SplitHostPort(u)
	if err != nil {
		t.Fatal(err)
	}
	var port uint16
	_, err = fmt.Sscanf(portText, "%d", &port)
	if err != nil {
		t.Fatal(err)
	}
	c := newDNSConnector()
	out, ok := c.queryDoH("a.example.com", dohResolverInfo{Host: host, Port: port, Path: "/dns-query"}, "TXT")
	if !ok || string(out) != string(queryResult) {
		t.Fatalf("doh query mismatch: ok=%v out=%q", ok, out)
	}
}

func TestDNSQueryDoHRejectsQueriesPastCXXStackBuffer(t *testing.T) {
	serverHit := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serverHit = true
		t.Fatalf("oversized DoH query reached server")
	}))
	defer server.Close()
	u := strings.TrimPrefix(server.URL, "https://")
	host, portText, err := net.SplitHostPort(u)
	if err != nil {
		t.Fatal(err)
	}
	var port uint16
	_, err = fmt.Sscanf(portText, "%d", &port)
	if err != nil {
		t.Fatal(err)
	}
	longLabels := strings.Repeat("aaaaaaaaaa.", 60) + "example.com"
	c := newDNSConnector()
	out, ok := c.queryDoH(longLabels, dohResolverInfo{Host: host, Port: port, Path: "/dns-query"}, "TXT")
	if ok || len(out) != 0 {
		t.Fatalf("oversized DoH query succeeded: ok=%v out=%x", ok, out)
	}
	if serverHit {
		t.Fatal("server was hit")
	}
}

func decryptUploadFrameFromQName(t *testing.T, qname string, domain string, key []byte) []byte {
	t.Helper()
	parts := strings.Split(strings.Trim(qname, "."), ".")
	domainParts := strings.Split(strings.Trim(domain, "."), ".")
	if len(parts) < 5+len(domainParts) {
		t.Fatalf("qname too short: %s", qname)
	}
	dataParts := parts[4 : len(parts)-len(domainParts)]
	encrypted := dnsBase32Decode(strings.Join(dataParts, ""))
	plain, err := aesCBCDecrypt(encrypted, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(plain) <= dnsHeaderSize {
		t.Fatalf("short upload frame: %x", plain)
	}
	return plain
}

func buildTestDNSResponse(query []byte, qtype string, payload []byte) []byte {
	resp := make([]byte, 12)
	copy(resp[:2], query[:2])
	resp[2] = 0x81
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 1)
	resp = append(resp, query[12:]...)
	resp = append(resp, 0xc0, 0x0c)
	qcode := dnsQtypeCode(qtype)
	resp = append(resp, byte(qcode>>8), byte(qcode), 0x00, 0x01)
	resp = append(resp, 0x00, 0x00, 0x00, 0x3c)
	switch qcode {
	case 16:
		resp = append(resp, 0x00, byte(len(payload)+1), byte(len(payload)))
		resp = append(resp, payload...)
	case 1:
		resp = append(resp, 0x00, 0x04)
		resp = append(resp, payload[:4]...)
	case 28:
		resp = append(resp, 0x00, 0x10)
		resp = append(resp, payload[:16]...)
	}
	return resp
}
