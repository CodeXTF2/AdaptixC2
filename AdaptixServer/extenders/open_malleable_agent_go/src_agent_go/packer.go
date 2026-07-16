package main

import (
	"encoding/binary"
	"errors"
)

type wirePacker struct {
	buf []byte
}

func newWirePacker() *wirePacker {
	return &wirePacker{buf: make([]byte, 0, 4096)}
}

func (p *wirePacker) Size() int {
	return len(p.buf)
}

func (p *wirePacker) Bytes() []byte {
	return p.buf
}

func (p *wirePacker) Clear() {
	if cap(p.buf) > 1<<20 {
		p.buf = make([]byte, 0, 4096)
		return
	}
	p.buf = p.buf[:0]
}

func (p *wirePacker) Set32(index int, value uint32) {
	if index < 0 || index+4 > len(p.buf) {
		return
	}
	binary.BigEndian.PutUint32(p.buf[index:index+4], value)
}

func (p *wirePacker) Pack8(value byte) {
	p.buf = append(p.buf, value)
}

func (p *wirePacker) Pack16(value uint16) {
	var tmp [2]byte
	binary.BigEndian.PutUint16(tmp[:], value)
	p.buf = append(p.buf, tmp[:]...)
}

func (p *wirePacker) Pack32(value uint32) {
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], value)
	p.buf = append(p.buf, tmp[:]...)
}

func (p *wirePacker) Pack64(value uint64) {
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], value)
	p.buf = append(p.buf, tmp[:]...)
}

func (p *wirePacker) PackBytes(value []byte) {
	p.Pack32(uint32(len(value)))
	p.buf = append(p.buf, value...)
}

func (p *wirePacker) PackString(value string) {
	p.PackBytes([]byte(value))
}

func (p *wirePacker) PackFlatBytes(value []byte) {
	p.buf = append(p.buf, value...)
}

type littleReader struct {
	buf []byte
	idx int
}

func newLittleReader(buf []byte) *littleReader {
	return &littleReader{buf: buf}
}

func (r *littleReader) Remaining() int {
	if r.idx >= len(r.buf) {
		return 0
	}
	return len(r.buf) - r.idx
}

func (r *littleReader) Pos() int {
	return r.idx
}

func (r *littleReader) Uint8() byte {
	if r.Remaining() < 1 {
		return 0
	}
	value := r.buf[r.idx]
	r.idx++
	return value
}

func (r *littleReader) Uint32() uint32 {
	if r.Remaining() < 4 {
		return 0
	}
	value := binary.LittleEndian.Uint32(r.buf[r.idx : r.idx+4])
	r.idx += 4
	return value
}

func (r *littleReader) Bytes() []byte {
	size := r.Uint32()
	if size == 0 || uint32(r.Remaining()) < size {
		return nil
	}
	end := r.idx + int(size)
	value := r.buf[r.idx:end]
	r.idx = end
	return value
}

func (r *littleReader) String() string {
	b := r.Bytes()
	return string(cStringBytes(b))
}

func packLittle(values ...any) ([]byte, error) {
	out := make([]byte, 0)
	for _, value := range values {
		switch v := value.(type) {
		case []byte:
			out = append(out, v...)
		case string:
			b := []byte(v)
			if len(b) != 0 && b[len(b)-1] != 0 {
				b = append(b, 0)
			}
			var tmp [4]byte
			binary.LittleEndian.PutUint32(tmp[:], uint32(len(b)))
			out = append(out, tmp[:]...)
			out = append(out, b...)
		case uint32:
			var tmp [4]byte
			binary.LittleEndian.PutUint32(tmp[:], v)
			out = append(out, tmp[:]...)
		case int:
			var tmp [4]byte
			binary.LittleEndian.PutUint32(tmp[:], uint32(v))
			out = append(out, tmp[:]...)
		case bool:
			if v {
				out = append(out, 1)
			} else {
				out = append(out, 0)
			}
		default:
			return nil, errors.New("unsupported packLittle type")
		}
	}
	return out, nil
}
