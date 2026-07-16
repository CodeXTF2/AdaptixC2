package main

import (
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"time"
)

type tcpConnector struct {
	baseConnector
	port       uint16
	prepend    []byte
	listener   net.Listener
	conn       net.Conn
	recv       []byte
	frameBuf   []byte
	beat       []byte
	plainBeat  []byte
	rsaPublicN string
	rsaPublicE string
	connected  bool
}

func newTCPConnector() *tcpConnector {
	return &tcpConnector{}
}

func (c *tcpConnector) SetProfile(cfg *agentConfig, beat []byte) error {
	if cfg == nil {
		return errors.New("nil config")
	}
	c.port = cfg.TCP.Port
	c.prepend = append([]byte(nil), cfg.TCP.Prepend...)
	c.rsaPublicN = cfg.TCP.RSAPublicN
	c.rsaPublicE = cfg.TCP.RSAPublicE
	if len(beat) > 64 {
		sessionKey := beat[52:68]
		encryptedBeat, err := buildSessionEnvelope(beat[4:], sessionKey, c.rsaPublicN, c.rsaPublicE)
		if err != nil {
			return err
		}
		c.plainBeat = append([]byte(nil), beat...)
		c.beat = make([]byte, 4+len(encryptedBeat))
		copy(c.beat, beat[:4])
		copy(c.beat[4:], encryptedBeat)
	}
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(int(c.port)))
	if err != nil {
		return err
	}
	c.listener = ln
	return nil
}

func (c *tcpConnector) WaitForConnection() bool {
	if c.listener == nil {
		return false
	}
	conn, err := c.listener.Accept()
	if err != nil {
		return false
	}
	c.conn = conn
	c.connected = true
	c.listen()
	c.connected = true
	return true
}

func (c *tcpConnector) listen() {
	if c.conn == nil {
		return
	}
	c.sendData(c.beat)
}

func (c *tcpConnector) IsConnected() bool {
	return c.connected && c.conn != nil
}

func (c *tcpConnector) Exchange(plain []byte, sessionKey []byte) {
	var encrypted []byte
	var err error
	if len(plain) > 0 {
		encrypted, err = aesCBCEncrypt(plain, sessionKey)
		if err != nil {
			encrypted = nil
		}
	}
	c.sendData(encrypted)
	if len(c.recv) == 0 {
		return
	}
	decrypted, err := aesCBCDecrypt(c.recv, sessionKey)
	if err != nil {
		c.RecvClear()
		return
	}
	c.recv = decrypted
}

func (c *tcpConnector) UpdateSessionKey(sessionKey []byte) {
	if len(sessionKey) != 16 || len(c.plainBeat) < 68 {
		return
	}
	copy(c.plainBeat[52:68], sessionKey)
	encryptedBeat, err := buildSessionEnvelope(c.plainBeat[4:], sessionKey, c.rsaPublicN, c.rsaPublicE)
	if err != nil {
		return
	}
	c.beat = make([]byte, 4+len(encryptedBeat))
	copy(c.beat, c.plainBeat[:4])
	copy(c.beat[4:], encryptedBeat)
}

func (c *tcpConnector) RecvData() []byte {
	return c.recv
}

func (c *tcpConnector) RecvClear() {
	c.recv = nil
}

func (c *tcpConnector) Disconnect() {
	if c.conn != nil {
		_ = c.conn.Close()
	}
	c.conn = nil
	c.connected = false
	c.recv = nil
	c.frameBuf = nil
}

func (c *tcpConnector) Close() error {
	c.Disconnect()
	if c.listener != nil {
		err := c.listener.Close()
		c.listener = nil
		return err
	}
	return nil
}

func (c *tcpConnector) Sleep(workingSleep uint32, sleepDelay uint32, jitter uint32, hasOutput bool) {}

func (c *tcpConnector) sendRaw(data []byte) error {
	if c.conn == nil {
		return errors.New("not connected")
	}
	if len(data) == 0 {
		return nil
	}
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(data)))
	if _, err := c.conn.Write(size[:]); err != nil {
		c.connected = false
		return err
	}
	for len(data) > 0 {
		chunk := data
		if len(chunk) > 0x1000 {
			chunk = chunk[:0x1000]
		}
		n, err := c.conn.Write(chunk)
		if err != nil {
			c.connected = false
			return err
		}
		data = data[n:]
	}
	return nil
}

func (c *tcpConnector) sendData(data []byte) {
	c.recv = nil
	if len(data) != 0 {
		if err := c.sendRaw(data); err != nil {
			return
		}
	}
	frame, fatal := c.readFrame()
	if fatal {
		c.connected = false
		return
	}
	c.recv = frame
}

func (c *tcpConnector) readFrame() ([]byte, bool) {
	if c.conn == nil {
		return nil, true
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(time.Millisecond))
	var buf [0x1000]byte
	for {
		frame, done, fatal := c.consumeFrameBuffer()
		if done || fatal {
			return frame, fatal
		}
		n, err := c.conn.Read(buf[:])
		if n > 0 {
			c.frameBuf = append(c.frameBuf, buf[:n]...)
			continue
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return nil, false
			}
			return nil, true
		}
	}
}

func (c *tcpConnector) consumeFrameBuffer() ([]byte, bool, bool) {
	if len(c.frameBuf) < 4 {
		return nil, false, false
	}
	size := binary.LittleEndian.Uint32(c.frameBuf[:4])
	if size == 0 {
		c.frameBuf = c.frameBuf[4:]
		return nil, true, false
	}
	if size > 64<<20 {
		return nil, true, true
	}
	total := 4 + int(size)
	if len(c.frameBuf) < total {
		return nil, false, false
	}
	frame := append([]byte(nil), c.frameBuf[4:total]...)
	c.frameBuf = c.frameBuf[total:]
	return frame, true, false
}
