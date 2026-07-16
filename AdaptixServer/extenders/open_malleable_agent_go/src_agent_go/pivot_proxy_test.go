package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func TestPivotterLinkWriteAndProcess(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	serverFrame := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		writeLittleFrame(conn, append(little32(0x11223344), []byte("hi")...))
		frame, err := readLittleFrame(conn, 1024)
		if err == nil {
			serverFrame <- frame
		}
		writeLittleFrame(conn, []byte("pong"))
		time.Sleep(25 * time.Millisecond)
	}()

	p := newPivotter()
	out := newWirePacker()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := parseTestPort(t, portStr)
	p.LinkPivotTCP(77, commandLink, "127.0.0.1", port, out)

	got := out.Bytes()
	if len(got) < 19 {
		t.Fatalf("short link response: %x", got)
	}
	if binary.BigEndian.Uint32(got[0:4]) != 77 || binary.BigEndian.Uint32(got[4:8]) != commandLink {
		t.Fatalf("unexpected link header: %x", got[:8])
	}
	if got[8] != pivotTypeTCP {
		t.Fatalf("pivot type = %d, want %d", got[8], pivotTypeTCP)
	}
	if binary.BigEndian.Uint32(got[9:13]) != 0x11223344 {
		t.Fatalf("pivot agent id mismatch: %x", got[9:13])
	}
	if !bytes.Equal(got[17:], []byte("hi")) {
		t.Fatalf("pivot payload = %q, want hi", got[17:])
	}

	p.WritePivot(77, []byte("ping"))
	select {
	case frame := <-serverFrame:
		if string(frame) != "ping" {
			t.Fatalf("server frame = %q, want ping", frame)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for pivot write")
	}

	out.Clear()
	for i := 0; i < 10 && out.Size() == 0; i++ {
		p.ProcessPivots(out)
		time.Sleep(10 * time.Millisecond)
	}
	got = out.Bytes()
	if len(got) < 20 {
		t.Fatalf("short pivot process response: %x", got)
	}
	if binary.BigEndian.Uint32(got[4:8]) != commandPivotExec {
		t.Fatalf("command = %#x, want pivot exec", binary.BigEndian.Uint32(got[4:8]))
	}
	if !bytes.Equal(got[16:], []byte("pong")) {
		t.Fatalf("pivot process payload = %q, want pong", got[16:])
	}
}

func TestPivotterZeroLengthFrameDoesNotDisconnect(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	defer client.Close()

	p := newPivotter()
	p.pivots = append(p.pivots, &pivotData{id: 91, typ: pivotTypeTCP, conn: client})
	out := newWirePacker()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = server.Write(little32(0))
		time.Sleep(20 * time.Millisecond)
		writeLittleFrame(server, []byte("after-zero"))
	}()

	p.ProcessPivots(out)
	if out.Size() != 0 {
		t.Fatalf("zero frame should not emit output: %x", out.Bytes())
	}
	if len(p.pivots) != 1 {
		t.Fatalf("zero frame disconnected pivot")
	}
	for i := 0; i < 10 && out.Size() == 0; i++ {
		p.ProcessPivots(out)
		time.Sleep(10 * time.Millisecond)
	}
	got := out.Bytes()
	if len(got) < 26 || binary.BigEndian.Uint32(got[4:8]) != commandPivotExec {
		t.Fatalf("missing pivot exec after zero frame: %x", got)
	}
	if !bytes.Equal(got[16:], []byte("after-zero")) {
		t.Fatalf("payload after zero frame = %q", got[16:])
	}
	<-done
}

func TestPivotterProcessesOneBufferedFramePerPassLikeCXX(t *testing.T) {
	p := newPivotter()
	p.pivots = append(p.pivots, &pivotData{
		id:      92,
		typ:     pivotTypeTCP,
		conn:    &scriptedProxyConn{},
		readBuf: append(littleFrameBytes([]byte("first")), littleFrameBytes([]byte("second"))...),
	})
	out := newWirePacker()

	p.ProcessPivots(out)
	assertSinglePivotExecPayload(t, out.Bytes(), 92, []byte("first"))
	if len(p.pivots) != 1 {
		t.Fatalf("pivot should remain linked after first frame")
	}

	out.Clear()
	p.ProcessPivots(out)
	assertSinglePivotExecPayload(t, out.Bytes(), 92, []byte("second"))
}

func TestProxyfireTCPConnectWriteAndReceive(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	received := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if err == nil {
			received <- append([]byte(nil), buf[:n]...)
		}
		_, _ = conn.Write([]byte("from-server"))
	}()

	p := newProxyfire()
	out := newWirePacker()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := parseTestPort(t, portStr)
	p.ConnectMessageTCP(55, 2, "127.0.0.1", port, out)
	if out.Size() != 0 {
		t.Fatalf("connect should defer success until process: %x", out.Bytes())
	}
	if len(p.tunnels) != 1 {
		t.Fatalf("tunnel count = %d, want 1", len(p.tunnels))
	}
	if p.tunnels[0].state != tunnelStateConnect {
		t.Fatalf("initial tunnel state = %d, want connect", p.tunnels[0].state)
	}
	p.ProcessTunnels(out)
	if binary.BigEndian.Uint32(out.Bytes()[0:4]) != 55 ||
		binary.BigEndian.Uint32(out.Bytes()[4:8]) != commandTunnelStartTCP ||
		binary.BigEndian.Uint32(out.Bytes()[12:16]) != uint32(tunnelCreateSuccess) {
		t.Fatalf("unexpected connect response: %x", out.Bytes())
	}
	out.Clear()

	p.ConnectWriteTCP(55, []byte("from-agent"), out)
	select {
	case got := <-received:
		if string(got) != "from-agent" {
			t.Fatalf("server received = %q, want from-agent", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for proxy write")
	}

	out.Clear()
	for i := 0; i < 10 && out.Size() == 0; i++ {
		p.ProcessTunnels(out)
		time.Sleep(10 * time.Millisecond)
	}
	got := out.Bytes()
	if len(got) < 23 {
		t.Fatalf("short proxy recv response: %x", got)
	}
	if binary.BigEndian.Uint32(got[0:4]) != 55 || binary.BigEndian.Uint32(got[4:8]) != commandTunnelWriteTCP {
		t.Fatalf("unexpected proxy data header: %x", got[:8])
	}
	size := int(binary.BigEndian.Uint32(got[8:12]))
	if len(got) < 12+size {
		t.Fatalf("truncated proxy payload: %x", got)
	}
	if !bytes.Equal(got[12:12+size], []byte("from-server")) {
		t.Fatalf("proxy payload = %q, want from-server", got[12:12+size])
	}
}

func TestProxyfireUDPConnectDefersSuccessUntilProcess(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	_, portStr, err := net.SplitHostPort(server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	p := newProxyfire()
	out := newWirePacker()
	p.ConnectMessageUDP(90, "127.0.0.1", parseTestPort(t, portStr), out)
	if out.Size() != 0 {
		t.Fatalf("udp connect should defer success until process: %x", out.Bytes())
	}
	if len(p.tunnels) != 1 || p.tunnels[0].state != tunnelStateConnect {
		t.Fatalf("unexpected pending udp tunnel: %+v", p.tunnels)
	}
	p.ProcessTunnels(out)
	got := out.Bytes()
	if len(got) != 16 ||
		binary.BigEndian.Uint32(got[0:4]) != 90 ||
		binary.BigEndian.Uint32(got[4:8]) != commandTunnelStartTCP ||
		binary.BigEndian.Uint32(got[8:12]) != 2 ||
		binary.BigEndian.Uint32(got[12:16]) != uint32(tunnelCreateSuccess) {
		t.Fatalf("unexpected udp connect response: %x", got)
	}
	if p.tunnels[0].state != tunnelStateReady {
		t.Fatalf("udp tunnel state = %d, want ready", p.tunnels[0].state)
	}
}

func TestProxyfireProcessTunnelsRepeatsRecvPassesLikeCXX(t *testing.T) {
	chunks := make([][]byte, 20)
	for i := range chunks {
		chunks[i] = []byte{byte('A' + i)}
	}
	p := newProxyfire()
	p.tunnels = append(p.tunnels, &tunnelData{
		channelID: 0x77889900,
		typ:       2,
		conn:      &scriptedProxyConn{reads: chunks},
		state:     tunnelStateReady,
		mode:      tunnelModeSendTCP,
	})
	out := newWirePacker()

	p.ProcessTunnels(out)

	got := out.Bytes()
	off := 0
	frames := 0
	for off < len(got) {
		if off+12 > len(got) {
			t.Fatalf("truncated frame at %d: %x", off, got)
		}
		if binary.BigEndian.Uint32(got[off:off+4]) != 0x77889900 ||
			binary.BigEndian.Uint32(got[off+4:off+8]) != commandTunnelWriteTCP {
			t.Fatalf("unexpected frame header at %d: %x", off, got)
		}
		size := int(binary.BigEndian.Uint32(got[off+8 : off+12]))
		if size != 1 || off+12+size > len(got) {
			t.Fatalf("unexpected frame size at %d: %x", off, got)
		}
		if got[off+12] != byte('A'+frames) {
			t.Fatalf("frame %d payload = %q", frames, got[off+12])
		}
		off += 12 + size
		frames++
	}
	if frames != len(chunks) {
		t.Fatalf("frames = %d, want %d; raw=%x", frames, len(chunks), got)
	}
}

func TestProxyfireTCPWriteTimeoutQueuesDataLikeCXXWouldBlock(t *testing.T) {
	conn := &scriptedProxyConn{writeErr: timeoutError{}}
	p := newProxyfire()
	p.tunnels = append(p.tunnels, &tunnelData{
		channelID: 0x41424344,
		typ:       2,
		conn:      conn,
		state:     tunnelStateReady,
		mode:      tunnelModeSendTCP,
	})
	out := newWirePacker()

	p.ConnectWriteTCP(0x41424344, []byte("queued"), out)

	if out.Size() != 0 {
		t.Fatalf("would-block write should not emit close/control frame: %x", out.Bytes())
	}
	if len(p.tunnels) != 1 || p.tunnels[0].state != tunnelStateReady {
		t.Fatalf("tunnel should remain ready after would-block write: %#v", p.tunnels)
	}
	if string(p.tunnels[0].writeBuffer) != "queued" {
		t.Fatalf("write buffer = %q, want queued", p.tunnels[0].writeBuffer)
	}
}

func TestProxyfireConnectCloseArmsTimerDuringCloseProxyLikeCXX(t *testing.T) {
	conn := &scriptedProxyConn{}
	p := newProxyfire()
	p.tunnels = append(p.tunnels, &tunnelData{
		channelID: 0x51525354,
		typ:       2,
		conn:      conn,
		state:     tunnelStateReady,
		mode:      tunnelModeSendTCP,
	})

	p.ConnectClose(0x51525354)
	if len(p.tunnels) != 1 || p.tunnels[0].state != tunnelStateClose {
		t.Fatalf("connect close did not mark tunnel closed: %#v", p.tunnels)
	}
	if !p.tunnels[0].closeTimer.IsZero() {
		t.Fatalf("close timer should be armed by closeProxy, got %v", p.tunnels[0].closeTimer)
	}

	p.closeProxy()
	if len(p.tunnels) != 1 || p.tunnels[0].closeTimer.IsZero() || conn.closed {
		t.Fatalf("first closeProxy should arm timer without closing: tunnels=%#v closed=%v", p.tunnels, conn.closed)
	}

	p.tunnels[0].closeTimer = time.Now().Add(-2 * time.Second)
	p.closeProxy()
	if len(p.tunnels) != 0 || !conn.closed {
		t.Fatalf("expired close timer should remove and close tunnel: tunnels=%#v closed=%v", p.tunnels, conn.closed)
	}
}

func writeLittleFrame(w io.Writer, data []byte) {
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(data)))
	_, _ = w.Write(hdr[:])
	_, _ = w.Write(data)
}

func littleFrameBytes(data []byte) []byte {
	frame := make([]byte, 4+len(data))
	binary.LittleEndian.PutUint32(frame[:4], uint32(len(data)))
	copy(frame[4:], data)
	return frame
}

func assertSinglePivotExecPayload(t *testing.T, got []byte, pivotID uint32, payload []byte) {
	t.Helper()
	if len(got) != 16+len(payload) {
		t.Fatalf("pivot frame length = %d, want %d; raw=%x", len(got), 16+len(payload), got)
	}
	if binary.BigEndian.Uint32(got[0:4]) != 0 ||
		binary.BigEndian.Uint32(got[4:8]) != commandPivotExec ||
		binary.BigEndian.Uint32(got[8:12]) != pivotID ||
		binary.BigEndian.Uint32(got[12:16]) != uint32(len(payload)) {
		t.Fatalf("unexpected pivot exec header: %x", got[:16])
	}
	if !bytes.Equal(got[16:], payload) {
		t.Fatalf("pivot payload = %q, want %q", got[16:], payload)
	}
}

type scriptedProxyConn struct {
	reads    [][]byte
	writeErr error
	closed   bool
}

func (c *scriptedProxyConn) Read(p []byte) (int, error) {
	if len(c.reads) == 0 {
		return 0, timeoutError{}
	}
	chunk := c.reads[0]
	c.reads = c.reads[1:]
	return copy(p, chunk), nil
}

func (c *scriptedProxyConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return len(p), nil
}
func (c *scriptedProxyConn) Close() error {
	c.closed = true
	return nil
}
func (c *scriptedProxyConn) LocalAddr() net.Addr              { return testAddr("local") }
func (c *scriptedProxyConn) RemoteAddr() net.Addr             { return testAddr("remote") }
func (c *scriptedProxyConn) SetDeadline(time.Time) error      { return nil }
func (c *scriptedProxyConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scriptedProxyConn) SetWriteDeadline(time.Time) error { return nil }

type timeoutError struct{}

func (timeoutError) Error() string   { return "timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

type testAddr string

func (a testAddr) Network() string { return string(a) }
func (a testAddr) String() string  { return string(a) }

func little32(value uint32) []byte {
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], value)
	return buf[:]
}

func parseTestPort(t *testing.T, value string) uint16 {
	t.Helper()
	var port uint16
	if _, err := fmt.Sscanf(value, "%d", &port); err != nil {
		t.Fatal(err)
	}
	return port
}
