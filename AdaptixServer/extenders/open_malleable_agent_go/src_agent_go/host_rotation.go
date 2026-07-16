package main

import (
	"fmt"
	"strings"
)

func rotationModeName(mode uint32) string {
	switch mode {
	case rotationFallback:
		return "fallback"
	case rotationRandom:
		return "random"
	default:
		return "round_robin"
	}
}

func validRotationMode(mode uint32) bool {
	return mode == rotationRoundRobin || mode == rotationFallback || mode == rotationRandom
}

func cleanFirstDNSName(src string) string {
	src = strings.TrimLeft(src, " \t\r\n")
	var b strings.Builder
	for i := 0; i < len(src); i++ {
		ch := src[i]
		if ch == ',' || ch == ';' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			break
		}
		if ch >= 'A' && ch <= 'Z' {
			ch = ch - 'A' + 'a'
		}
		if b.Len() < 255 {
			b.WriteByte(ch)
		}
	}
	return strings.TrimRight(b.String(), ".")
}

func packHostMessage(out *wirePacker, ok bool, msg string) {
	if ok {
		out.Pack8(1)
	} else {
		out.Pack8(0)
	}
	out.PackString(msg)
}

func formatHTTPHost(address string, port uint16) string {
	return fmt.Sprintf("%s:%d", address, port)
}
