package main

import (
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"time"
)

type pivotData struct {
	id      uint32
	typ     byte
	conn    net.Conn
	readBuf []byte
}

type pivotter struct {
	pivots []*pivotData
}

func newPivotter() *pivotter {
	return &pivotter{}
}

func (p *pivotter) LinkPivotTCP(taskID uint32, commandID uint32, address string, port uint16, out *wirePacker) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(address, strconv.Itoa(int(port))), 5*time.Second)
	if err != nil {
		packCommandError(out, taskID, errnoGeneric)
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	frame, err := readLittleFrame(conn, 16*1024*1024)
	if err != nil || len(frame) <= 4 {
		_ = conn.Close()
		packCommandError(out, taskID, errnoGeneric)
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	p.pivots = append(p.pivots, &pivotData{id: taskID, typ: pivotTypeTCP, conn: conn})

	out.Pack32(taskID)
	out.Pack32(commandID)
	out.Pack8(pivotTypeTCP)
	out.Pack32(binary.LittleEndian.Uint32(frame[:4]))
	out.PackBytes(frame[4:])
}

func (p *pivotter) UnlinkPivot(taskID uint32, commandID uint32, pivotID uint32, out *wirePacker) {
	var result byte
	for i, pivot := range p.pivots {
		if pivot.id != pivotID {
			continue
		}
		result = pivot.typ
		_ = pivot.conn.Close()
		p.pivots = append(p.pivots[:i], p.pivots[i+1:]...)
		break
	}
	out.Pack32(taskID)
	out.Pack32(commandID)
	out.Pack32(pivotID)
	out.Pack8(result)
}

func (p *pivotter) WritePivot(pivotID uint32, data []byte) {
	if len(data) == 0 {
		return
	}
	for _, pivot := range p.pivots {
		if pivot.id != pivotID || pivot.typ != pivotTypeTCP {
			continue
		}
		var size [4]byte
		binary.LittleEndian.PutUint32(size[:], uint32(len(data)))
		_ = pivot.conn.SetWriteDeadline(time.Now().Add(2500 * time.Millisecond))
		_, _ = pivot.conn.Write(size[:])
		_, _ = pivot.conn.Write(data)
		_ = pivot.conn.SetWriteDeadline(time.Time{})
		return
	}
}

func (p *pivotter) ProcessPivots(out *wirePacker) {
	for i := 0; i < len(p.pivots); i++ {
		pivot := p.pivots[i]
		closed := false
		handled, fatal := p.consumeOnePivotFrame(pivot, out)
		if fatal {
			closed = true
		}
		if !handled && !closed {
			_ = pivot.conn.SetReadDeadline(time.Now().Add(time.Millisecond))
			tmp := make([]byte, 64*1024)
			n, err := pivot.conn.Read(tmp)
			_ = pivot.conn.SetReadDeadline(time.Time{})
			if n > 0 {
				pivot.readBuf = append(pivot.readBuf, tmp[:n]...)
				_, fatal = p.consumeOnePivotFrame(pivot, out)
				if fatal {
					closed = true
				}
			}
			if err != nil && !isTimeout(err) && err != io.EOF {
				closed = true
			}
			if err == io.EOF {
				closed = true
			}
		}
		if closed {
			_ = pivot.conn.Close()
			out.Pack32(0)
			out.Pack32(commandUnlink)
			out.Pack32(pivot.id)
			out.Pack8(pivotTypeDisconnect)
			p.pivots = append(p.pivots[:i], p.pivots[i+1:]...)
			i--
		}
	}
}

func (p *pivotter) consumeOnePivotFrame(pivot *pivotData, out *wirePacker) (handled bool, fatal bool) {
	if len(pivot.readBuf) < 4 {
		return false, false
	}
	frameSize := binary.LittleEndian.Uint32(pivot.readBuf[:4])
	if frameSize == 0 {
		pivot.readBuf = pivot.readBuf[4:]
		return true, false
	}
	if frameSize > 16*1024*1024 {
		return true, true
	}
	size := int(frameSize)
	if len(pivot.readBuf) < 4+size {
		return false, false
	}
	data := pivot.readBuf[4 : 4+size]
	out.Pack32(0)
	out.Pack32(commandPivotExec)
	out.Pack32(pivot.id)
	out.PackBytes(data)
	pivot.readBuf = pivot.readBuf[4+size:]
	return true, false
}

func readLittleFrame(r io.Reader, max int) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	size := int(binary.LittleEndian.Uint32(hdr[:]))
	if size <= 0 || size > max {
		return nil, io.ErrUnexpectedEOF
	}
	buf := make([]byte, size)
	_, err := io.ReadFull(r, buf)
	return buf, err
}

func isTimeout(err error) bool {
	netErr, ok := err.(net.Error)
	return ok && netErr.Timeout()
}
