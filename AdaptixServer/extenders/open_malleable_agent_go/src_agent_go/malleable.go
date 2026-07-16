package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"unicode"
)

type malleableTransformType int
type malleableTerminationType int
type malleableHTTPMethod int

const (
	malleableTransformBase64 malleableTransformType = iota
	malleableTransformBase64URL
	malleableTransformNetbios
	malleableTransformNetbiosU
	malleableTransformMask
	malleableTransformPrepend
	malleableTransformAppend
)

const (
	malleableTermHeader malleableTerminationType = iota
	malleableTermParameter
	malleableTermPrint
	malleableTermURIAppend
)

const (
	malleableHTTPGet malleableHTTPMethod = iota
	malleableHTTPPost
)

type malleableTransform struct {
	Type     malleableTransformType
	Argument string
}

type malleableTermination struct {
	Type   malleableTerminationType
	Target string
}

type malleableTransformChain struct {
	Transforms  []malleableTransform
	Termination malleableTermination
}

type malleableHTTPConfig struct {
	Headers    []string
	Parameters []string
	Metadata   *malleableTransformChain
	ID         *malleableTransformChain
	Output     *malleableTransformChain
}

type malleableHTTPTransaction struct {
	Variant string
	Method  malleableHTTPMethod
	URIs    []string
	Client  malleableHTTPConfig
	Server  malleableHTTPConfig
}

type malleableProfile struct {
	ProfileName          string
	UserAgent            string
	UserAgentSet         bool
	HeadersRemove        []string
	HTTPGetTransactions  []malleableHTTPTransaction
	HTTPPostTransactions []malleableHTTPTransaction
}

type malleableHTTPRequest struct {
	Method  string
	URI     string
	Headers []string
	Body    []byte
}

type malleableHTTPResponse struct {
	StatusCode int
	Headers    []string
	Body       []byte
}

func malleableTransformApply(chain *malleableTransformChain, input []byte) ([]byte, error) {
	if chain == nil || input == nil {
		return nil, errors.New("invalid transform input")
	}
	current := append([]byte(nil), input...)
	for _, transform := range chain.Transforms {
		var next []byte
		var err error
		switch transform.Type {
		case malleableTransformBase64:
			next = []byte(base64.StdEncoding.EncodeToString(current))
		case malleableTransformBase64URL:
			next = []byte(base64.RawURLEncoding.EncodeToString(current))
		case malleableTransformNetbios:
			next = malleableNetbiosEncode(current, 'a')
		case malleableTransformNetbiosU:
			next = malleableNetbiosEncode(current, 'A')
		case malleableTransformMask:
			next, err = malleableMaskEncode(current)
		case malleableTransformPrepend:
			next = append([]byte(transform.Argument), current...)
		case malleableTransformAppend:
			next = append(append([]byte(nil), current...), []byte(transform.Argument)...)
		default:
			err = errors.New("unknown transform")
		}
		if err != nil {
			return nil, err
		}
		current = next
	}
	return current, nil
}

func malleableTransformReverse(chain *malleableTransformChain, input []byte) ([]byte, error) {
	if chain == nil || input == nil {
		return nil, errors.New("invalid transform input")
	}
	current := append([]byte(nil), input...)
	for i := len(chain.Transforms) - 1; i >= 0; i-- {
		transform := chain.Transforms[i]
		var next []byte
		var err error
		switch transform.Type {
		case malleableTransformBase64, malleableTransformBase64URL:
			next, err = malleableBase64Decode(current)
		case malleableTransformNetbios:
			next, err = malleableNetbiosDecode(current, 'a')
		case malleableTransformNetbiosU:
			next, err = malleableNetbiosDecode(current, 'A')
		case malleableTransformMask:
			next, err = malleableMaskDecode(current)
		case malleableTransformPrepend:
			argLen := len(transform.Argument)
			if len(current) < argLen {
				err = errors.New("prepend reverse underflow")
			} else {
				next = append([]byte(nil), current[argLen:]...)
			}
		case malleableTransformAppend:
			argLen := len(transform.Argument)
			if len(current) < argLen {
				err = errors.New("append reverse underflow")
			} else {
				next = append([]byte(nil), current[:len(current)-argLen]...)
			}
		default:
			err = errors.New("unknown transform")
		}
		if err != nil {
			return nil, err
		}
		current = next
	}
	return current, nil
}

func malleableBase64Decode(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return []byte{}, nil
	}
	out := make([]byte, 0, ((len(input)+3)/4)*3)
	for i := 0; i < len(input); {
		var sextet [4]byte
		validCount := 0
		for k := 0; k < 4 && i < len(input); k++ {
			val := malleableBase64DecodeChar(input[i])
			i++
			switch val {
			case -1:
				continue
			case -2:
				k--
				continue
			default:
				sextet[validCount] = byte(val)
				validCount++
			}
		}
		if validCount >= 2 {
			triple := uint32(sextet[0])<<18 | uint32(sextet[1])<<12 | uint32(sextet[2])<<6 | uint32(sextet[3])
			out = append(out, byte((triple>>16)&0xff))
			if validCount >= 3 {
				out = append(out, byte((triple>>8)&0xff))
			}
			if validCount >= 4 {
				out = append(out, byte(triple&0xff))
			}
		}
	}
	return out, nil
}

func malleableBase64DecodeChar(c byte) int {
	switch {
	case c == '=':
		return -1
	case c >= 'A' && c <= 'Z':
		return int(c - 'A')
	case c >= 'a' && c <= 'z':
		return int(c-'a') + 26
	case c >= '0' && c <= '9':
		return int(c-'0') + 52
	case c == '+' || c == '-':
		return 62
	case c == '/' || c == '_':
		return 63
	default:
		return -2
	}
}

func malleableNetbiosEncode(input []byte, base byte) []byte {
	out := make([]byte, len(input)*2)
	for i, b := range input {
		out[i*2] = base + (b >> 4)
		out[i*2+1] = base + (b & 0x0f)
	}
	return out
}

func malleableNetbiosDecode(input []byte, base byte) ([]byte, error) {
	if len(input)%2 != 0 {
		return nil, errors.New("invalid netbios length")
	}
	out := make([]byte, len(input)/2)
	for i := range out {
		high := input[i*2] - base
		low := input[i*2+1] - base
		out[i] = (high << 4) | low
	}
	return out, nil
}

func malleableMaskEncode(input []byte) ([]byte, error) {
	key, err := randomBytes(4)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 4+len(input))
	copy(out, key)
	for i, b := range input {
		out[4+i] = b ^ key[i%4]
	}
	return out, nil
}

func malleableMaskDecode(input []byte) ([]byte, error) {
	if len(input) < 4 {
		return nil, errors.New("invalid mask length")
	}
	key := input[:4]
	data := input[4:]
	out := make([]byte, len(data))
	for i, b := range data {
		out[i] = b ^ key[i%4]
	}
	return out, nil
}

type malleableParser struct {
	input string
	pos   int
}

func parseMalleableProfile(profileText string) (*malleableProfile, error) {
	p := &malleableParser{input: profileText}
	profile := &malleableProfile{}
	for p.pos < len(p.input) {
		if p.matchKeyword("set") {
			switch {
			case p.matchKeyword("useragent"):
				if userAgent, ok := p.parseStringOK(); ok {
					profile.UserAgent = userAgent
					profile.UserAgentSet = true
				}
				p.consumeSemicolon()
			case p.matchKeyword("sample_name"):
				profile.ProfileName = p.parseString()
				p.consumeSemicolon()
			case p.matchKeyword("headers_remove"):
				for _, token := range strings.Split(p.parseString(), ",") {
					token = strings.TrimSpace(token)
					if token != "" {
						profile.HeadersRemove = append(profile.HeadersRemove, token)
					}
				}
				p.consumeSemicolon()
			default:
				p.skipStatement()
			}
			continue
		}
		if txn := p.parseHTTPTransaction("http-get"); txn != nil {
			profile.HTTPGetTransactions = append(profile.HTTPGetTransactions, *txn)
			continue
		}
		if txn := p.parseHTTPTransaction("http-post"); txn != nil {
			profile.HTTPPostTransactions = append(profile.HTTPPostTransactions, *txn)
			continue
		}
		if p.peek() < 0 {
			break
		}
		p.pos++
	}
	return profile, nil
}

func (p *malleableParser) skipWhitespace() {
	for p.pos < len(p.input) && unicode.IsSpace(rune(p.input[p.pos])) {
		p.pos++
	}
}

func (p *malleableParser) skipComments() {
	for p.pos < len(p.input) {
		p.skipWhitespace()
		if p.pos < len(p.input) && p.input[p.pos] == '#' {
			for p.pos < len(p.input) && p.input[p.pos] != '\n' {
				p.pos++
			}
			continue
		}
		break
	}
}

func (p *malleableParser) peek() int {
	p.skipComments()
	if p.pos >= len(p.input) {
		return -1
	}
	return int(p.input[p.pos])
}

func (p *malleableParser) next() int {
	p.skipComments()
	if p.pos >= len(p.input) {
		return -1
	}
	ch := p.input[p.pos]
	p.pos++
	return int(ch)
}

func (p *malleableParser) matchKeyword(keyword string) bool {
	p.skipComments()
	if !strings.HasPrefix(p.input[p.pos:], keyword) {
		return false
	}
	end := p.pos + len(keyword)
	if end < len(p.input) {
		ch := p.input[end]
		if !unicode.IsSpace(rune(ch)) && ch != '{' && ch != ';' {
			return false
		}
	}
	p.pos = end
	return true
}

func (p *malleableParser) parseString() string {
	out, _ := p.parseStringOK()
	return out
}

func (p *malleableParser) parseStringOK() (string, bool) {
	p.skipComments()
	if p.peek() != '"' {
		return "", false
	}
	p.pos++
	var out strings.Builder
	for p.pos < len(p.input) && p.input[p.pos] != '"' {
		c := p.input[p.pos]
		p.pos++
		if c == '\\' && p.pos < len(p.input) {
			next := p.input[p.pos]
			p.pos++
			switch next {
			case 'n':
				c = '\n'
			case 'r':
				c = '\r'
			case 't':
				c = '\t'
			case '\\', '"':
				c = next
			case 'x':
				if p.pos+1 < len(p.input) {
					v, err := strconv.ParseUint(p.input[p.pos:p.pos+2], 16, 8)
					if err != nil {
						v = 0
					}
					c = byte(v)
					p.pos += 2
				}
			case 'u':
				if p.pos+3 < len(p.input) {
					v, err := strconv.ParseUint(p.input[p.pos:p.pos+4], 16, 32)
					if err != nil {
						v = 0
					}
					p.pos += 4
					writeCXXUnicodeEscape(&out, uint32(v))
					continue
				}
			default:
				c = next
			}
		}
		out.WriteByte(c)
	}
	if p.pos < len(p.input) && p.input[p.pos] == '"' {
		p.pos++
	}
	return cString(out.String()), true
}

func writeCXXUnicodeEscape(out *strings.Builder, codepoint uint32) {
	switch {
	case codepoint <= 0x7f:
		out.WriteByte(byte(codepoint))
	case codepoint <= 0x7ff:
		out.WriteByte(byte(0xc0 | ((codepoint >> 6) & 0x1f)))
		out.WriteByte(byte(0x80 | (codepoint & 0x3f)))
	default:
		out.WriteByte(byte(0xe0 | ((codepoint >> 12) & 0x0f)))
		out.WriteByte(byte(0x80 | ((codepoint >> 6) & 0x3f)))
		out.WriteByte(byte(0x80 | (codepoint & 0x3f)))
	}
}

func cString(value string) string {
	if nul := strings.IndexByte(value, 0); nul >= 0 {
		return value[:nul]
	}
	return value
}

func (p *malleableParser) parseIdentifier() string {
	p.skipComments()
	start := p.pos
	for p.pos < len(p.input) {
		ch := p.input[p.pos]
		if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' {
			p.pos++
			continue
		}
		break
	}
	return p.input[start:p.pos]
}

func (p *malleableParser) consumeSemicolon() {
	p.skipComments()
	if p.peek() == ';' {
		p.pos++
	}
}

func (p *malleableParser) skipStatement() {
	for {
		ch := p.peek()
		if ch < 0 || ch == ';' || ch == '}' {
			break
		}
		p.next()
	}
	if p.peek() == ';' {
		p.next()
	}
}

func (p *malleableParser) parseTransformChain() *malleableTransformChain {
	chain := &malleableTransformChain{}
	for p.peek() != '}' && p.peek() >= 0 {
		keyword := p.parseIdentifier()
		if keyword == "" {
			break
		}
		if tt, ok := parseMalleableTransformType(keyword); ok {
			transform := malleableTransform{Type: tt}
			if tt == malleableTransformPrepend || tt == malleableTransformAppend {
				transform.Argument = p.parseString()
			}
			p.consumeSemicolon()
			chain.Transforms = append(chain.Transforms, transform)
			continue
		}
		if term, ok := parseMalleableTerminationType(keyword); ok {
			chain.Termination = malleableTermination{Type: term, Target: p.parseString()}
			p.consumeSemicolon()
			break
		}
		break
	}
	return chain
}

func parseMalleableTransformType(name string) (malleableTransformType, bool) {
	switch name {
	case "base64":
		return malleableTransformBase64, true
	case "base64url":
		return malleableTransformBase64URL, true
	case "netbios":
		return malleableTransformNetbios, true
	case "netbiosu":
		return malleableTransformNetbiosU, true
	case "mask":
		return malleableTransformMask, true
	case "prepend":
		return malleableTransformPrepend, true
	case "append":
		return malleableTransformAppend, true
	default:
		return 0, false
	}
}

func parseMalleableTerminationType(name string) (malleableTerminationType, bool) {
	switch name {
	case "header":
		return malleableTermHeader, true
	case "parameter":
		return malleableTermParameter, true
	case "print":
		return malleableTermPrint, true
	case "uri-append":
		return malleableTermURIAppend, true
	default:
		return 0, false
	}
}

func (p *malleableParser) parseHTTPConfigBlock(config *malleableHTTPConfig, blockName string) bool {
	if !p.matchKeyword(blockName) {
		return false
	}
	if p.peek() != '{' {
		return false
	}
	p.next()
	for p.peek() != '}' && p.peek() >= 0 {
		switch {
		case p.matchKeyword("header"):
			name, nameOK := p.parseStringOK()
			value, valueOK := p.parseStringOK()
			if nameOK && valueOK {
				config.Headers = append(config.Headers, name+": "+value)
			}
			p.consumeSemicolon()
		case p.matchKeyword("parameter"):
			key, keyOK := p.parseStringOK()
			value, valueOK := p.parseStringOK()
			if keyOK && valueOK {
				config.Parameters = append(config.Parameters, key+"="+value)
			}
			p.consumeSemicolon()
		case p.matchKeyword("metadata"):
			if p.peek() == '{' {
				p.next()
				config.Metadata = p.parseTransformChain()
				if p.peek() == '}' {
					p.next()
				}
			}
		case p.matchKeyword("id"):
			if p.peek() == '{' {
				p.next()
				config.ID = p.parseTransformChain()
				if p.peek() == '}' {
					p.next()
				}
			}
		case p.matchKeyword("output"):
			if p.peek() == '{' {
				p.next()
				config.Output = p.parseTransformChain()
				if p.peek() == '}' {
					p.next()
				}
			}
		default:
			p.skipStatement()
		}
	}
	if p.peek() == '}' {
		p.next()
	}
	return true
}

func (p *malleableParser) parseHTTPTransaction(transactionType string) *malleableHTTPTransaction {
	if !p.matchKeyword(transactionType) {
		return nil
	}
	txn := &malleableHTTPTransaction{Variant: "default"}
	if transactionType == "http-post" {
		txn.Method = malleableHTTPPost
	}
	if p.peek() == '"' {
		txn.Variant = p.parseString()
	}
	if p.peek() != '{' {
		return nil
	}
	p.next()
	for p.peek() != '}' && p.peek() >= 0 {
		switch {
		case p.matchKeyword("set"):
			if p.matchKeyword("uri") {
				for _, uri := range strings.Fields(p.parseString()) {
					txn.URIs = append(txn.URIs, uri)
				}
				p.consumeSemicolon()
			} else if p.matchKeyword("verb") {
				verb := strings.ToUpper(p.parseString())
				if verb == "GET" {
					txn.Method = malleableHTTPGet
				} else if verb == "POST" {
					txn.Method = malleableHTTPPost
				}
				p.consumeSemicolon()
			} else {
				p.skipStatement()
			}
		case p.parseHTTPConfigBlock(&txn.Client, "client"):
		case p.parseHTTPConfigBlock(&txn.Server, "server"):
		default:
			p.next()
		}
	}
	if p.peek() == '}' {
		p.next()
	}
	return txn
}

func (p *malleableProfile) findTransaction(transactions []malleableHTTPTransaction, variant string) *malleableHTTPTransaction {
	target := variant
	if target == "" {
		target = "default"
	}
	for i := range transactions {
		if transactions[i].Variant == target {
			return &transactions[i]
		}
	}
	return nil
}

func (p *malleableProfile) findVariantForURI(transactions []malleableHTTPTransaction, uri string) string {
	best := ""
	bestLen := 0
	for i := range transactions {
		for _, base := range transactions[i].URIs {
			if len(base) >= bestLen && strings.HasPrefix(uri, base) {
				best = transactions[i].Variant
				bestLen = len(base)
			}
		}
	}
	return best
}

func (p *malleableProfile) buildGetRequest(variant string, metadata []byte) (*malleableHTTPRequest, error) {
	txn := p.findTransaction(p.HTTPGetTransactions, variant)
	if txn == nil || len(txn.URIs) == 0 {
		return nil, errors.New("invalid get transaction")
	}
	req := &malleableHTTPRequest{Method: methodName(txn.Method), URI: txn.URIs[rand.IntN(len(txn.URIs))]}
	if p.UserAgentSet {
		req.addHeader("User-Agent", p.UserAgent)
	}
	if err := req.addConfig(txn.Client); err != nil {
		return nil, err
	}
	if txn.Client.Metadata != nil {
		if err := applyAndPlace(txn.Client.Metadata, metadata, req); err != nil {
			return nil, err
		}
	}
	req.removeHeaders(p.HeadersRemove)
	return req, nil
}

func (p *malleableProfile) buildPostRequest(variant string, sessionID []byte, output []byte) (*malleableHTTPRequest, error) {
	txn := p.findTransaction(p.HTTPPostTransactions, variant)
	if txn == nil || len(txn.URIs) == 0 {
		return nil, errors.New("invalid post transaction")
	}
	req := &malleableHTTPRequest{Method: methodName(txn.Method), URI: txn.URIs[rand.IntN(len(txn.URIs))]}
	if p.UserAgentSet {
		req.addHeader("User-Agent", p.UserAgent)
	}
	if err := req.addConfig(txn.Client); err != nil {
		return nil, err
	}
	if txn.Client.ID != nil {
		if err := applyAndPlace(txn.Client.ID, sessionID, req); err != nil {
			return nil, err
		}
	}
	if txn.Client.Output != nil {
		if err := applyAndPlace(txn.Client.Output, output, req); err != nil {
			return nil, err
		}
	}
	req.removeHeaders(p.HeadersRemove)
	return req, nil
}

func (p *malleableProfile) parseGetResponse(variant string, response *malleableHTTPResponse) ([]byte, error) {
	txn := p.findTransaction(p.HTTPGetTransactions, variant)
	if txn == nil || txn.Server.Output == nil {
		return nil, errors.New("output transform not found")
	}
	var extracted []byte
	switch txn.Server.Output.Termination.Type {
	case malleableTermHeader:
		value, ok := response.headerValueOK(txn.Server.Output.Termination.Target)
		if !ok {
			return nil, errors.New("header output not found")
		}
		extracted = []byte(value)
	case malleableTermPrint:
		if len(response.Body) == 0 {
			return nil, errors.New("body output not found")
		}
		extracted = append([]byte(nil), response.Body...)
	default:
		return nil, errors.New("unsupported response termination")
	}
	return malleableTransformReverse(txn.Server.Output, cStringBytes(extracted))
}

func methodName(method malleableHTTPMethod) string {
	if method == malleableHTTPPost {
		return "POST"
	}
	return "GET"
}

func (r *malleableHTTPRequest) addConfig(config malleableHTTPConfig) error {
	for _, header := range config.Headers {
		name, value, ok := strings.Cut(header, ":")
		if ok {
			r.addHeader(name, strings.TrimLeft(value, " "))
		}
	}
	for _, param := range config.Parameters {
		r.addQuery(param)
	}
	return nil
}

func (r *malleableHTTPRequest) addHeader(name string, value string) {
	r.Headers = append(r.Headers, name+": "+value)
}

func (r *malleableHTTPRequest) addQuery(param string) {
	prefix := "?"
	if strings.Contains(r.URI, "?") {
		prefix = "&"
	}
	r.URI += prefix + param
}

func (r *malleableHTTPRequest) removeHeaders(headers []string) {
	if len(headers) == 0 || len(r.Headers) == 0 {
		return
	}
	filtered := r.Headers[:0]
	for _, header := range r.Headers {
		remove := false
		name, _, _ := strings.Cut(header, ":")
		for _, target := range headers {
			if strings.EqualFold(name, target) {
				remove = true
				break
			}
		}
		if !remove {
			filtered = append(filtered, header)
		}
	}
	r.Headers = filtered
}

func (r *malleableHTTPRequest) headerValue(name string) string {
	for _, header := range r.Headers {
		hname, value, ok := strings.Cut(header, ":")
		if ok && hname == name {
			return strings.TrimLeft(value, " ")
		}
	}
	return ""
}

func (r *malleableHTTPResponse) headerValue(name string) string {
	value, _ := r.headerValueOK(name)
	return value
}

func (r *malleableHTTPResponse) headerValueOK(name string) (string, bool) {
	for _, header := range r.Headers {
		hname, value, ok := strings.Cut(header, ":")
		if ok && hname == name {
			return strings.TrimLeft(value, " "), true
		}
	}
	return "", false
}

func applyAndPlace(chain *malleableTransformChain, data []byte, req *malleableHTTPRequest) error {
	transformed, err := malleableTransformApply(chain, data)
	if err != nil {
		return err
	}
	switch chain.Termination.Type {
	case malleableTermHeader:
		req.addHeader(chain.Termination.Target, string(cStringBytes(transformed)))
	case malleableTermParameter:
		req.addQuery(fmt.Sprintf("%s=%s", chain.Termination.Target, string(cStringBytes(transformed))))
	case malleableTermPrint:
		req.Body = transformed
	case malleableTermURIAppend:
		req.URI += string(cStringBytes(transformed))
	default:
		return errors.New("unknown termination")
	}
	return nil
}

func cStringBytes(value []byte) []byte {
	if nul := bytes.IndexByte(value, 0); nul >= 0 {
		return value[:nul]
	}
	return value
}
