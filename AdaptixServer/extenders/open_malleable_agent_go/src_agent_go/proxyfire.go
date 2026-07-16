package main

import (
	"net"
	"strconv"
	"time"
)

type tunnelData struct {
	channelID    uint32
	typ          uint32
	conn         net.Conn
	listener     net.Listener
	udpConn      *net.UDPConn
	udpAddr      *net.UDPAddr
	state        byte
	mode         byte
	port         uint16
	start        time.Time
	wait         time.Duration
	closeTimer   time.Time
	writeBuffer  []byte
	paused       bool
	serverPaused bool
}

type proxyfire struct {
	tunnels []*tunnelData
}

func newProxyfire() *proxyfire {
	return &proxyfire{}
}

func (p *proxyfire) ConnectMessageTCP(channelID uint32, typ uint32, address string, port uint16, out *wirePacker) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(address, strconv.Itoa(int(port))), 100*time.Millisecond)
	if err != nil {
		packProxyStatus(out, channelID, commandTunnelStartTCP, typ, tunnelCreateError)
		return
	}
	p.addProxyData(&tunnelData{
		channelID: channelID,
		typ:       typ,
		conn:      conn,
		state:     tunnelStateConnect,
		mode:      tunnelModeSendTCP,
		start:     time.Now(),
		wait:      30 * time.Second,
	})
}

func (p *proxyfire) ConnectMessageUDP(channelID uint32, address string, port uint16, out *wirePacker) {
	udpAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(address, strconv.Itoa(int(port))))
	if err != nil {
		packProxyStatus(out, channelID, commandTunnelStartTCP, 2, tunnelCreateError)
		return
	}
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		packProxyStatus(out, channelID, commandTunnelStartTCP, 2, tunnelCreateError)
		return
	}
	p.addProxyData(&tunnelData{
		channelID: channelID,
		typ:       2,
		udpConn:   conn,
		udpAddr:   udpAddr,
		state:     tunnelStateConnect,
		mode:      tunnelModeSendUDP,
		port:      port,
		start:     time.Now(),
		wait:      30 * time.Second,
	})
}

func (p *proxyfire) ConnectMessageReverse(tunnelID uint32, port uint16, out *wirePacker) {
	for _, t := range p.tunnels {
		if t.mode == tunnelModeReverseTCP && t.port == port && t.state != tunnelStateClose {
			packProxyStatus(out, tunnelID, commandTunnelReverse, t.typ, tunnelCreateError)
			return
		}
	}
	listener, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(int(port))))
	if err != nil {
		packProxyStatus(out, tunnelID, commandTunnelReverse, 5, tunnelCreateError)
		return
	}
	p.addProxyData(&tunnelData{
		channelID: tunnelID,
		typ:       5,
		listener:  listener,
		state:     tunnelStateConnect,
		mode:      tunnelModeReverseTCP,
		port:      port,
		start:     time.Now(),
	})
	packProxyStatus(out, tunnelID, commandTunnelReverse, 5, tunnelStateConnect)
}

func (p *proxyfire) ConnectWriteTCP(channelID uint32, data []byte, out *wirePacker) {
	if len(data) == 0 {
		return
	}
	for _, t := range p.tunnels {
		if t.channelID != channelID || t.state != tunnelStateReady || t.conn == nil {
			continue
		}
		if len(t.writeBuffer) > 0 {
			p.queueTunnelWrite(t, data, out)
			return
		}
		_ = t.conn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
		n, err := t.conn.Write(data)
		_ = t.conn.SetWriteDeadline(time.Time{})
		if err != nil && n == 0 {
			if isTimeout(err) {
				p.queueTunnelWrite(t, data, out)
				return
			}
			t.state = tunnelStateClose
			packProxyStatus(out, channelID, commandTunnelClose, 0, tunnelCreateError)
			return
		}
		if n < len(data) {
			p.queueTunnelWrite(t, data[n:], out)
		}
		return
	}
}

func (p *proxyfire) ConnectWriteUDP(channelID uint32, data []byte) {
	if len(data) == 0 {
		return
	}
	for _, t := range p.tunnels {
		if t.channelID == channelID && t.state == tunnelStateReady && t.udpConn != nil && t.udpAddr != nil {
			_, _ = t.udpConn.WriteToUDP(data, t.udpAddr)
			return
		}
	}
}

func (p *proxyfire) ConnectPause(channelID uint32) {
	for _, t := range p.tunnels {
		if t.channelID == channelID {
			t.serverPaused = true
			return
		}
	}
}

func (p *proxyfire) ConnectResume(channelID uint32) {
	for _, t := range p.tunnels {
		if t.channelID == channelID {
			t.serverPaused = false
			return
		}
	}
}

func (p *proxyfire) ConnectClose(channelID uint32) {
	for _, t := range p.tunnels {
		if t.channelID == channelID && t.state != tunnelStateClose {
			t.state = tunnelStateClose
			return
		}
	}
}

func (p *proxyfire) ProcessTunnels(out *wirePacker) {
	p.checkProxy(out)
	p.flushProxy(out)
	finish := time.Now().Add(2500 * time.Millisecond)
	for p.recvProxy(out) > 0 && time.Now().Before(finish) {
	}
	p.closeProxy()
}

func (p *proxyfire) addProxyData(t *tunnelData) {
	p.tunnels = append(p.tunnels, t)
}

func (p *proxyfire) queueTunnelWrite(t *tunnelData, data []byte, out *wirePacker) {
	if len(t.writeBuffer)+len(data) > tunnelBufferHardCap {
		t.writeBuffer = nil
		t.state = tunnelStateClose
		packProxyStatus(out, t.channelID, commandTunnelClose, 0, errnoNoBufferSpace)
		return
	}
	t.writeBuffer = append(t.writeBuffer, data...)
	if len(t.writeBuffer) > tunnelBufferHighWatermark && !t.paused {
		t.paused = true
		packProxyControl(out, t.channelID, commandTunnelPause)
	}
}

func (p *proxyfire) checkProxy(out *wirePacker) {
	for _, t := range p.tunnels {
		if t.state != tunnelStateConnect {
			continue
		}
		switch t.mode {
		case tunnelModeReverseTCP:
			if t.listener == nil {
				continue
			}
			if tcp, ok := t.listener.(*net.TCPListener); ok {
				_ = tcp.SetDeadline(time.Now().Add(time.Millisecond))
			}
			conn, err := t.listener.Accept()
			if err != nil {
				continue
			}
			cidBytes, randErr := randomBytes(4)
			if randErr != nil {
				_ = conn.Close()
				continue
			}
			cid := uint32(cidBytes[0])<<24 | uint32(cidBytes[1])<<16 | uint32(cidBytes[2])<<8 | uint32(cidBytes[3])
			out.Pack32(t.channelID)
			out.Pack32(commandTunnelAccept)
			out.Pack32(cid)
			p.addProxyData(&tunnelData{
				channelID: cid,
				typ:       t.typ,
				conn:      conn,
				state:     tunnelStateReady,
				mode:      tunnelModeSendTCP,
				start:     time.Now(),
				wait:      180 * time.Second,
			})
		case tunnelModeSendTCP:
			if t.conn == nil {
				t.state = tunnelStateClose
				packProxyStatus(out, t.channelID, commandTunnelStartTCP, t.typ, tunnelCreateError)
				continue
			}
			t.state = tunnelStateReady
			packProxyStatus(out, t.channelID, commandTunnelStartTCP, t.typ, tunnelCreateSuccess)
		case tunnelModeSendUDP:
			if t.udpConn == nil {
				t.state = tunnelStateClose
				packProxyStatus(out, t.channelID, commandTunnelStartTCP, t.typ, tunnelCreateError)
				continue
			}
			t.state = tunnelStateReady
			packProxyStatus(out, t.channelID, commandTunnelStartTCP, t.typ, tunnelCreateSuccess)
		default:
			if !t.start.IsZero() && t.wait > 0 && time.Since(t.start) > t.wait {
				t.state = tunnelStateClose
				packProxyStatus(out, t.channelID, commandTunnelStartTCP, t.typ, tunnelCreateError)
			}
			continue
		}
		if !t.start.IsZero() && t.wait > 0 && t.state == tunnelStateConnect && time.Since(t.start) > t.wait {
			t.state = tunnelStateClose
			packProxyStatus(out, t.channelID, commandTunnelStartTCP, t.typ, tunnelCreateError)
		}
	}
}

func (p *proxyfire) recvProxy(out *wirePacker) uint32 {
	count := uint32(0)
	for _, t := range p.tunnels {
		if out.Size() > 0x400000 {
			break
		}
		if t.state != tunnelStateReady || t.serverPaused || len(t.writeBuffer) > tunnelBufferHighWatermark {
			continue
		}
		if t.mode == tunnelModeSendUDP && t.udpConn != nil {
			count += p.recvProxyUDP(t, out)
			continue
		}
		if t.conn != nil {
			count += p.recvProxyTCP(t, out)
		}
	}
	return count
}

func (p *proxyfire) recvProxyTCP(t *tunnelData, out *wirePacker) uint32 {
	count := uint32(0)
	buf := make([]byte, 64*1024)
	for i := 0; i < 16 && out.Size() <= 0x400000; i++ {
		_ = t.conn.SetReadDeadline(time.Now().Add(time.Millisecond))
		n, err := t.conn.Read(buf)
		_ = t.conn.SetReadDeadline(time.Time{})
		if n > 0 {
			packProxyData(out, t.channelID, buf[:n])
			count++
		}
		if err != nil {
			if !isTimeout(err) {
				t.state = tunnelStateClose
				packProxyStatus(out, t.channelID, commandTunnelStartTCP, t.typ, tunnelCreateError)
			}
			return count
		}
	}
	return count
}

func (p *proxyfire) recvProxyUDP(t *tunnelData, out *wirePacker) uint32 {
	buf := make([]byte, 0xffff)
	_ = t.udpConn.SetReadDeadline(time.Now().Add(time.Millisecond))
	n, _, err := t.udpConn.ReadFromUDP(buf)
	_ = t.udpConn.SetReadDeadline(time.Time{})
	if n > 0 {
		packProxyData(out, t.channelID, buf[:n])
		return 1
	}
	if err != nil && !isTimeout(err) {
		t.state = tunnelStateClose
		packProxyStatus(out, t.channelID, commandTunnelStartTCP, t.typ, tunnelCreateError)
	}
	return 0
}

func (p *proxyfire) flushProxy(out *wirePacker) {
	for _, t := range p.tunnels {
		if t.state != tunnelStateReady || len(t.writeBuffer) == 0 || t.conn == nil {
			continue
		}
		_ = t.conn.SetWriteDeadline(time.Now().Add(time.Millisecond))
		n, err := t.conn.Write(t.writeBuffer)
		_ = t.conn.SetWriteDeadline(time.Time{})
		if n > 0 {
			t.writeBuffer = append(t.writeBuffer[:0], t.writeBuffer[n:]...)
			if len(t.writeBuffer) == 0 {
				t.writeBuffer = nil
			}
			if t.paused && len(t.writeBuffer) < tunnelBufferLowWatermark {
				t.paused = false
				packProxyControl(out, t.channelID, commandTunnelResume)
			}
		}
		if err != nil && !isTimeout(err) {
			t.writeBuffer = nil
			t.state = tunnelStateClose
			packProxyStatus(out, t.channelID, commandTunnelClose, 0, tunnelCreateError)
		}
	}
}

func (p *proxyfire) closeProxy() {
	now := time.Now()
	for i := 0; i < len(p.tunnels); i++ {
		t := p.tunnels[i]
		if t.state != tunnelStateClose {
			continue
		}
		if t.closeTimer.IsZero() {
			t.closeTimer = now
			continue
		}
		if now.Sub(t.closeTimer) < time.Second {
			continue
		}
		if t.conn != nil {
			_ = t.conn.Close()
		}
		if t.udpConn != nil {
			_ = t.udpConn.Close()
		}
		if t.listener != nil {
			_ = t.listener.Close()
		}
		p.tunnels = append(p.tunnels[:i], p.tunnels[i+1:]...)
		i--
	}
}

func packProxyStatus(out *wirePacker, channelID uint32, commandID uint32, typ uint32, result any) {
	out.Pack32(channelID)
	out.Pack32(commandID)
	out.Pack32(typ)
	switch v := result.(type) {
	case byte:
		out.Pack32(uint32(v))
	case uint32:
		out.Pack32(v)
	default:
		out.Pack32(errnoGeneric)
	}
}

func packProxyControl(out *wirePacker, channelID uint32, commandID uint32) {
	out.Pack32(channelID)
	out.Pack32(commandID)
}

func packProxyData(out *wirePacker, channelID uint32, data []byte) {
	out.Pack32(channelID)
	out.Pack32(commandTunnelWriteTCP)
	out.PackBytes(data)
}
