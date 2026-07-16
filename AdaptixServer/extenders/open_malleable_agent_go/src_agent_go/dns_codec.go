package main

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	dnsSeqXorMask         uint32 = 0x39913991
	dnsMaxLabelSize              = 63
	dnsResponsePayloadCap        = 4096
	dnsBase32Alphabet            = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
)

func dnsToHex32(value uint32) string {
	return fmt.Sprintf("%08x", value)
}

func dnsBase32Encode(src []byte) string {
	if len(src) == 0 {
		return ""
	}
	var out strings.Builder
	out.Grow((len(src)*8 + 4) / 5)
	bitBuffer := uint32(0)
	bitCount := 0
	for _, b := range src {
		bitBuffer = (bitBuffer << 8) | uint32(b)
		bitCount += 8
		for bitCount >= 5 {
			bitCount -= 5
			out.WriteByte(dnsBase32Alphabet[(bitBuffer>>bitCount)&0x1f])
		}
	}
	if bitCount > 0 {
		out.WriteByte(dnsBase32Alphabet[(bitBuffer<<(5-bitCount))&0x1f])
	}
	return out.String()
}

func dnsBase32Decode(src string) []byte {
	var out []byte
	bitBuffer := uint32(0)
	bitCount := 0
	for i := 0; i < len(src); i++ {
		c := src[i]
		var val byte
		switch {
		case c >= 'A' && c <= 'Z':
			val = c - 'A'
		case c >= 'a' && c <= 'z':
			val = c - 'a'
		case c >= '2' && c <= '7':
			val = c - '2' + 26
		default:
			continue
		}
		bitBuffer = (bitBuffer << 5) | uint32(val)
		bitCount += 5
		for bitCount >= 8 {
			bitCount -= 8
			out = append(out, byte((bitBuffer>>bitCount)&0xff))
		}
	}
	return out
}

func dnsBase64Decode(src string) []byte {
	out, err := base64.StdEncoding.DecodeString(src)
	if err == nil {
		return out
	}
	filtered := make([]byte, 0, len(src))
	for i := 0; i < len(src); i++ {
		c := src[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' {
			filtered = append(filtered, c)
		}
	}
	out, _ = base64.StdEncoding.DecodeString(string(filtered))
	return out
}

func dnsBuildQName(sid string, op string, seq uint32, idx uint32, dataLabel string, domain string) string {
	dataPart := dataLabel
	if dataPart == "" {
		dataPart = "x"
	}
	domPart := strings.Trim(domain, ".")
	parts := []string{
		sid,
		op,
		dnsToHex32(seq ^ dnsSeqXorMask),
		dnsToHex32(idx ^ dnsSeqXorMask),
		dataPart,
	}
	if domPart != "" {
		parts = append(parts, domPart)
	}
	return strings.Join(parts, ".")
}

func dnsEncodeName(host string) ([]byte, error) {
	if host == "" {
		return []byte{0}, nil
	}
	labels := strings.Split(strings.Trim(host, "."), ".")
	out := make([]byte, 0, len(host)+2)
	for _, label := range labels {
		if label == "" {
			break
		}
		if len(label) > dnsMaxLabelSize {
			label = label[:dnsMaxLabelSize]
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	return out, nil
}

func dnsBuildDataLabels(src []byte, labelSize int) (string, error) {
	if len(src) == 0 || labelSize <= 0 || labelSize > dnsMaxLabelSize {
		return "", errors.New("invalid dns data label input")
	}
	encoded := dnsBase32Encode(src)
	labels := make([]string, 0, (len(encoded)+labelSize-1)/labelSize)
	for len(encoded) > 0 {
		chunk := encoded
		if len(chunk) > labelSize {
			chunk = chunk[:labelSize]
		}
		labels = append(labels, chunk)
		encoded = encoded[len(chunk):]
	}
	return strings.Join(labels, "."), nil
}

func dnsCompress(in []byte) ([]byte, bool) {
	if len(in) == 0 {
		return nil, false
	}
	var buf bytes.Buffer
	zw, err := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	if err != nil {
		return nil, false
	}
	if _, err = zw.Write(in); err != nil {
		_ = zw.Close()
		return nil, false
	}
	if err = zw.Close(); err != nil {
		return nil, false
	}
	if buf.Len() == 0 || buf.Len() >= len(in) {
		return nil, false
	}
	return buf.Bytes(), true
}

func dnsDecompress(in []byte, expectedLen int) ([]byte, bool) {
	if len(in) == 0 || expectedLen <= 0 {
		return nil, false
	}
	zr, err := zlib.NewReader(bytes.NewReader(in))
	if err != nil {
		return nil, false
	}
	defer zr.Close()
	out, err := io.ReadAll(zr)
	if err != nil || len(out) != expectedLen {
		return nil, false
	}
	return out, true
}

func dnsQtypeCode(qtype string) uint16 {
	if len(qtype) > 7 {
		qtype = qtype[:7]
	}
	switch strings.ToUpper(qtype) {
	case "A":
		return 1
	case "AAAA":
		return 28
	default:
		return 16
	}
}

func dnsBuildWireQuery(qname string, qtype string, id uint16) ([]byte, error) {
	encodedName, err := dnsEncodeName(qname)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 12, 12+len(encodedName)+4)
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], 0x0100)
	binary.BigEndian.PutUint16(out[4:6], 1)
	out = append(out, encodedName...)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], dnsQtypeCode(qtype))
	binary.BigEndian.PutUint16(tail[2:4], 1)
	out = append(out, tail[:]...)
	return out, nil
}

func dnsParseWireResponse(response []byte, qtype string) ([]byte, bool) {
	if len(response) <= 12 {
		return nil, false
	}
	qtypeCode := dnsQtypeCode(qtype)
	qdcount := int(binary.BigEndian.Uint16(response[4:6]))
	ancount := int(binary.BigEndian.Uint16(response[6:8]))
	pos := 12
	for qi := 0; qi < qdcount; qi++ {
		next, ok := dnsSkipName(response, pos)
		if !ok || next+4 > len(response) {
			return nil, false
		}
		pos = next + 4
	}
	var out []byte
	for ai := 0; ai < ancount; ai++ {
		next, ok := dnsSkipName(response, pos)
		if !ok || next+10 > len(response) {
			return nil, false
		}
		pos = next
		rrType := binary.BigEndian.Uint16(response[pos : pos+2])
		pos += 2
		pos += 2
		pos += 4
		rdlen := int(binary.BigEndian.Uint16(response[pos : pos+2]))
		pos += 2
		if pos+rdlen > len(response) {
			return nil, false
		}
		rdata := response[pos : pos+rdlen]
		switch {
		case qtypeCode == 16 && rrType == 16 && rdlen > 0:
			txt := dnsParseTXTData(rdata, dnsResponsePayloadCap)
			if len(txt) > 0 {
				return txt, true
			}
		case qtypeCode == 1 && rrType == 1 && rdlen >= 4:
			if len(out)+4 <= dnsResponsePayloadCap {
				out = append(out, rdata[:4]...)
			}
		case qtypeCode == 28 && rrType == 28 && rdlen >= 16:
			if len(out)+16 <= dnsResponsePayloadCap {
				out = append(out, rdata[:16]...)
			}
		}
		pos += rdlen
	}
	if (qtypeCode == 1 || qtypeCode == 28) && len(out) > 0 {
		return out, true
	}
	return nil, false
}

func dnsSkipName(msg []byte, pos int) (int, bool) {
	for pos < len(msg) {
		length := int(msg[pos])
		if length&0xc0 == 0xc0 {
			if pos+2 > len(msg) {
				return 0, false
			}
			return pos + 2, true
		}
		pos++
		if length == 0 {
			return pos, true
		}
		if pos+length > len(msg) {
			return 0, false
		}
		pos += length
	}
	return 0, false
}

func dnsParseTXTData(rdata []byte, limit int) []byte {
	out := make([]byte, 0, len(rdata))
	consumed := 0
	for consumed < len(rdata) {
		txtLen := int(rdata[consumed])
		consumed++
		if consumed+txtLen > len(rdata) {
			break
		}
		if txtLen > 0 && len(out)+txtLen <= limit {
			out = append(out, rdata[consumed:consumed+txtLen]...)
		}
		consumed += txtLen
	}
	return out
}

func dnsBuildFrame(payload []byte) []byte {
	data := payload
	flags := byte(0)
	if compressed, ok := dnsCompress(payload); ok {
		data = compressed
		flags = 1
	}
	out := make([]byte, 9+len(data))
	out[0] = flags
	binary.LittleEndian.PutUint32(out[5:9], uint32(len(payload)))
	copy(out[9:], data)
	return out
}

func dnsUnframe(frame []byte, maxSize uint32) ([]byte, bool) {
	if len(frame) <= 9 {
		return frame, false
	}
	flags := frame[0]
	orig := binary.LittleEndian.Uint32(frame[5:9])
	if orig == 0 || orig > maxSize {
		return frame, false
	}
	payload := frame[9:]
	if flags&1 != 0 {
		out, ok := dnsDecompress(payload, int(orig))
		return out, ok
	}
	if flags == 0 && int(orig) <= len(payload) {
		return append([]byte(nil), payload[:orig]...), true
	}
	return frame, false
}
