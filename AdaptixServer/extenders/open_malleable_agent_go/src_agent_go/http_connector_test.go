package main

import (
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestHTTPConnectorMalleableGetExchange(t *testing.T) {
	key := []byte("0123456789abcdef")
	profileText := `
set useragent "UA";
http-get {
    set uri "/stage";
    client {
        metadata {
            base64;
            header "Cookie";
        }
    }
    server {
        output {
            base64;
            print;
        }
    }
}`
	profile, err := parseMalleableProfile(profileText)
	if err != nil {
		t.Fatal(err)
	}
	tasksPlain := []byte("task-response")
	inner, err := aesCBCEncrypt(tasksPlain, key)
	if err != nil {
		t.Fatal(err)
	}
	outer, err := aesCBCEncrypt(inner, key)
	if err != nil {
		t.Fatal(err)
	}
	body, err := malleableTransformApply(profile.HTTPGetTransactions[0].Server.Output, outer)
	if err != nil {
		t.Fatal(err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/stage" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("Cookie") == "" {
			t.Fatalf("missing metadata header")
		}
		_, _ = w.Write(body)
	}))
	defer server.Close()

	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, portText, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	beat := make([]byte, 80)
	copy(beat[48:64], key)
	conn := newHTTPConnector()
	err = conn.SetProfile(&agentConfig{HTTP: profileHTTP{
		Servers:       []string{host},
		Ports:         []uint16{uint16(port)},
		MalleableText: profileText,
		RSAPublicN:    "3233",
		RSAPublicE:    "17",
	}}, beat)
	if err != nil {
		t.Fatal(err)
	}
	conn.Exchange(nil, key)
	if got := string(conn.RecvData()); got != string(tasksPlain) {
		t.Fatalf("recv mismatch: %q", got)
	}
}

func TestHTTPConnectorMalleableGetUsesFirstDuplicateResponseHeader(t *testing.T) {
	key := []byte("0123456789abcdef")
	profileText := `
http-get {
    set uri "/stage";
    client {
        metadata {
            base64;
            header "Cookie";
        }
    }
    server {
        output {
            base64;
            header "X-Task";
        }
    }
}`
	profile, err := parseMalleableProfile(profileText)
	if err != nil {
		t.Fatal(err)
	}
	tasksPlain := []byte("duplicate-header-task")
	inner, err := aesCBCEncrypt(tasksPlain, key)
	if err != nil {
		t.Fatal(err)
	}
	outer, err := aesCBCEncrypt(inner, key)
	if err != nil {
		t.Fatal(err)
	}
	firstHeader, err := malleableTransformApply(profile.HTTPGetTransactions[0].Server.Output, outer)
	if err != nil {
		t.Fatal(err)
	}
	wrongOuter, err := aesCBCEncrypt([]byte("wrong"), key)
	if err != nil {
		t.Fatal(err)
	}
	secondHeader, err := malleableTransformApply(profile.HTTPGetTransactions[0].Server.Output, wrongOuter)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("X-Task", string(firstHeader))
		w.Header().Add("X-Task", string(secondHeader))
	}))
	defer server.Close()

	host, port := splitTestServer(t, server.URL)
	beat := make([]byte, 80)
	copy(beat[48:64], key)
	conn := newHTTPConnector()
	err = conn.SetProfile(&agentConfig{HTTP: profileHTTP{
		Servers:       []string{host},
		Ports:         []uint16{port},
		MalleableText: profileText,
		RSAPublicN:    "3233",
		RSAPublicE:    "17",
	}}, beat)
	if err != nil {
		t.Fatal(err)
	}
	conn.Exchange(nil, key)
	if got := string(conn.RecvData()); got != string(tasksPlain) {
		t.Fatalf("recv mismatch: %q", got)
	}
}

func TestHTTPConnectorMalleableUsesCXXDefaultUserAgent(t *testing.T) {
	key := []byte("0123456789abcdef")
	profileText := `
http-get {
    set uri "/stage";
    client {
        metadata {
            base64;
            header "Cookie";
        }
    }
    server {
        output {
            print;
        }
    }
}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != defaultMalleableUserAgent {
			t.Fatalf("user agent = %q, want %q", r.UserAgent(), defaultMalleableUserAgent)
		}
	}))
	defer server.Close()

	host, port := splitTestServer(t, server.URL)
	beat := make([]byte, 80)
	copy(beat[48:64], key)
	conn := newHTTPConnector()
	err := conn.SetProfile(&agentConfig{HTTP: profileHTTP{
		Servers:       []string{host},
		Ports:         []uint16{port},
		MalleableText: profileText,
		RSAPublicN:    "3233",
		RSAPublicE:    "17",
	}}, beat)
	if err != nil {
		t.Fatal(err)
	}
	conn.Exchange(nil, key)
}

func TestHTTPConnectorMalleablePreservesEmptyProfileUserAgent(t *testing.T) {
	key := []byte("0123456789abcdef")
	profileText := `
set useragent "";
http-get {
    set uri "/stage";
    client {
        metadata {
            base64;
            header "Cookie";
        }
    }
    server {
        output {
            print;
        }
    }
}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "" {
			t.Fatalf("user agent = %q, want empty", r.UserAgent())
		}
	}))
	defer server.Close()

	host, port := splitTestServer(t, server.URL)
	beat := make([]byte, 80)
	copy(beat[48:64], key)
	conn := newHTTPConnector()
	err := conn.SetProfile(&agentConfig{HTTP: profileHTTP{
		Servers:       []string{host},
		Ports:         []uint16{port},
		MalleableText: profileText,
		RSAPublicN:    "3233",
		RSAPublicE:    "17",
	}}, beat)
	if err != nil {
		t.Fatal(err)
	}
	conn.Exchange(nil, key)
}

func TestHTTPConnectorMalleableHeadersRemoveKeepsProfileUserAgentFallback(t *testing.T) {
	key := []byte("0123456789abcdef")
	profileText := `
set useragent "ProfileUA";
set headers_remove "User-Agent";
http-get {
    set uri "/stage";
    client {
        metadata {
            base64;
            header "Cookie";
        }
    }
    server {
        output {
            print;
        }
    }
}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "ProfileUA" {
			t.Fatalf("user agent = %q, want ProfileUA", r.UserAgent())
		}
	}))
	defer server.Close()

	host, port := splitTestServer(t, server.URL)
	beat := make([]byte, 80)
	copy(beat[48:64], key)
	conn := newHTTPConnector()
	err := conn.SetProfile(&agentConfig{HTTP: profileHTTP{
		Servers:       []string{host},
		Ports:         []uint16{port},
		MalleableText: profileText,
		RSAPublicN:    "3233",
		RSAPublicE:    "17",
	}}, beat)
	if err != nil {
		t.Fatal(err)
	}
	conn.Exchange(nil, key)
}

func TestHTTPConnectorLegacyExchange(t *testing.T) {
	key := []byte("0123456789abcdef")
	beat := make([]byte, 80)
	copy(beat[48:64], key)
	tasksPlain := []byte("legacy-task-response")
	inner, err := aesCBCEncrypt(tasksPlain, key)
	if err != nil {
		t.Fatal(err)
	}
	outer, err := aesCBCEncrypt(inner, key)
	if err != nil {
		t.Fatal(err)
	}
	prefix := []byte("pre")
	suffix := []byte("tail")
	responseBody := append(append(append([]byte{}, prefix...), outer...), suffix...)

	var sawBody bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/legacy" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if r.UserAgent() != "LegacyUA" {
			t.Fatalf("user agent = %q", r.UserAgent())
		}
		if r.Header.Get("X-Beat") != base64.StdEncoding.EncodeToString(beat) {
			t.Fatalf("missing beat header")
		}
		body, _ := io.ReadAll(r.Body)
		sawBody = len(body) > 0
		_, _ = w.Write(responseBody)
	}))
	defer server.Close()

	host, port := splitTestServer(t, server.URL)
	conn := newHTTPConnector()
	err = conn.SetProfile(&agentConfig{HTTP: profileHTTP{
		Servers:       []string{host},
		Ports:         []uint16{port},
		HTTPMethod:    http.MethodPost,
		URIs:          []string{"/legacy"},
		Parameter:     "X-Beat",
		UserAgents:    []string{"LegacyUA"},
		HTTPHeaders:   "X-Test: one\r\n",
		AnswerPreSize: uint32(len(prefix)),
		AnswerSize:    uint32(len(prefix) + len(suffix)),
		RSAPublicN:    "3233",
		RSAPublicE:    "17",
	}}, beat)
	if err != nil {
		t.Fatal(err)
	}
	conn.Exchange([]byte("agent output"), key)
	if !sawBody {
		t.Fatal("legacy POST did not include encrypted body")
	}
	if got := string(conn.RecvData()); got != string(tasksPlain) {
		t.Fatalf("recv mismatch: %q", got)
	}
}

func TestHTTPConnectorLegacyRotateIndices(t *testing.T) {
	conn := &httpConnector{
		servers:      []string{"one", "two"},
		ports:        []uint16{80, 80},
		uris:         []string{"/a", "/b"},
		userAgents:   []string{"ua1", "ua2"},
		rotationMode: rotationRoundRobin,
	}
	conn.rotateIndices()
	if conn.serverIndex != 1 || conn.uriIndex != 1 || conn.userAgentIdx != 1 {
		t.Fatalf("indices = server:%d uri:%d ua:%d, want 1/1/1", conn.serverIndex, conn.uriIndex, conn.userAgentIdx)
	}
}

func TestHTTPTransportAppliesProxyCredentials(t *testing.T) {
	conn := &httpConnector{
		proxyType: 1,
		proxyURL:  "proxy.example:8080",
		proxyUser: "user",
		proxyPass: "pass",
	}
	tr, ok := conn.httpTransport().(*http.Transport)
	if !ok || tr.Proxy == nil {
		t.Fatal("missing proxy transport")
	}
	req, err := http.NewRequest(http.MethodGet, "http://target.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	proxyURL, err := tr.Proxy(req)
	if err != nil {
		t.Fatal(err)
	}
	if proxyURL.User == nil {
		t.Fatal("missing proxy credentials")
	}
	username := proxyURL.User.Username()
	password, _ := proxyURL.User.Password()
	if username != "user" || password != "pass" || !strings.Contains(proxyURL.String(), "proxy.example:8080") {
		t.Fatalf("proxy URL = %s, user=%q pass=%q", proxyURL.String(), username, password)
	}
}

func TestHTTPConnectorProxyURLAllowsZeroPortLikeCXX(t *testing.T) {
	conn := newHTTPConnector()
	if err := conn.SetProfile(&agentConfig{HTTP: profileHTTP{
		ProxyType: 1,
		ProxyHost: "proxy.example",
	}}, []byte("beat")); err != nil {
		t.Fatal(err)
	}
	if conn.proxyURL != "proxy.example:0" {
		t.Fatalf("proxyURL = %q", conn.proxyURL)
	}
}

func splitTestServer(t *testing.T, rawURL string) (string, uint16) {
	t.Helper()
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	host, portText, err := net.SplitHostPort(parsed.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	return host, uint16(port)
}
