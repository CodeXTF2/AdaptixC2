package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestMalleableTransformRoundTrip(t *testing.T) {
	chain := &malleableTransformChain{
		Transforms: []malleableTransform{
			{Type: malleableTransformPrepend, Argument: "AA"},
			{Type: malleableTransformAppend, Argument: "ZZ"},
			{Type: malleableTransformBase64},
			{Type: malleableTransformNetbios},
		},
		Termination: malleableTermination{Type: malleableTermHeader, Target: "X-Test"},
	}
	plain := []byte("payload")
	encoded, err := malleableTransformApply(chain, plain)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := malleableTransformReverse(chain, encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, plain) {
		t.Fatalf("round trip mismatch: got %q want %q", decoded, plain)
	}
}

func TestMalleableBase64DecodeMatchesCXXPermissiveDecoder(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "standard padding", input: "YQ==", want: "a"},
		{name: "partial padding", input: "YQ=", want: "a"},
		{name: "raw standard", input: "YQ", want: "a"},
		{name: "raw url", input: "SGVsbG8td29ybGRf", want: "Hello-world_"},
		{name: "skip invalid and whitespace", input: "Y !\nW\tJj", want: "abc"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := malleableBase64Decode([]byte(tt.input))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Fatalf("decode(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestMalleableParseStringMatchesCXXEscapesAndCStringUse(t *testing.T) {
	p := &malleableParser{input: `"A\xzzB\uD800C\x00D"`}
	got, ok := p.parseStringOK()
	if !ok {
		t.Fatal("parseStringOK failed")
	}
	want := "A"
	if got != want {
		t.Fatalf("parsed string bytes = % x, want % x", []byte(got), []byte(want))
	}
	var unicodeOut strings.Builder
	writeCXXUnicodeEscape(&unicodeOut, 0xd800)
	if got, want := unicodeOut.String(), "\xed\xa0\x80"; got != want {
		t.Fatalf("C++ unicode escape bytes = % x, want % x", []byte(got), []byte(want))
	}

	profile, err := parseMalleableProfile(`
set useragent "UA\x00ignored";
http-get {
    set uri "/stage\x00 /ignored";
    client {
        header "X-Test" "value\x00ignored";
        parameter "q" "one\x00ignored";
        metadata {
            prepend "AA\x00ignored";
            base64;
            header "Cookie\x00ignored";
        }
    }
}`)
	if err != nil {
		t.Fatal(err)
	}
	req, err := profile.buildGetRequest("", []byte("meta"))
	if err != nil {
		t.Fatal(err)
	}
	if profile.UserAgent != "UA" || req.URI != "/stage?q=one" {
		t.Fatalf("profile strings were not C-string truncated: useragent=%q uri=%q", profile.UserAgent, req.URI)
	}
	if !malleableTestContainsString(req.Headers, "X-Test: value") {
		t.Fatalf("header value was not C-string truncated: %q", req.Headers)
	}
	if req.headerValue("Cookie") != "QUFtZXRh" {
		t.Fatalf("transform argument or termination target was not C-string truncated: %q", req.Headers)
	}
}

func TestMalleableRequestStringPlacementsTruncateTransformedNULLikeCXX(t *testing.T) {
	profile, err := parseMalleableProfile(`
http-get {
    set uri "/stage";
    client {
        metadata {
            header "X-Meta";
        }
    }
}
http-post "query" {
    set uri "/submit";
    client {
        id {
            parameter "id";
        }
        output {
            print;
        }
    }
}
http-post "uri" {
    set uri "/submit";
    client {
        id {
            uri-append;
        }
        output {
            print;
        }
    }
}`)
	if err != nil {
		t.Fatal(err)
	}
	getReq, err := profile.buildGetRequest("", []byte("meta\x00tail"))
	if err != nil {
		t.Fatal(err)
	}
	if getReq.headerValue("X-Meta") != "meta" {
		t.Fatalf("header placement did not truncate transformed NUL: %q", getReq.Headers)
	}
	queryPost, err := profile.buildPostRequest("query", []byte("sid\x00tail"), []byte("out\x00body-tail"))
	if err != nil {
		t.Fatal(err)
	}
	if queryPost.URI != "/submit?id=sid" {
		t.Fatalf("parameter placement did not truncate transformed NUL: %q", queryPost.URI)
	}
	if !bytes.Equal(queryPost.Body, []byte("out\x00body-tail")) {
		t.Fatalf("print body should preserve transformed NUL bytes: %q", queryPost.Body)
	}
	uriPost, err := profile.buildPostRequest("uri", []byte("sid\x00tail"), []byte("out"))
	if err != nil {
		t.Fatal(err)
	}
	if uriPost.URI != "/submitsid" {
		t.Fatalf("uri-append placement did not truncate transformed NUL: %q", uriPost.URI)
	}
}

func TestMalleableProfileBuildAndParseGet(t *testing.T) {
	profileText := `
set useragent "UA";
set headers_remove "Remove-Me";
http-get {
    set uri "/a /b";
    client {
        header "Accept" "*/*";
        header "Remove-Me" "x";
        parameter "q" "1";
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
}
http-post {
    set uri "/submit";
    client {
        id {
            base64url;
            parameter "id";
        }
        output {
            netbios;
            print;
        }
    }
}`
	profile, err := parseMalleableProfile(profileText)
	if err != nil {
		t.Fatal(err)
	}
	req, err := profile.buildGetRequest("", []byte("meta"))
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != "GET" || req.headerValue("User-Agent") != "UA" || req.headerValue("Cookie") != "bWV0YQ==" {
		t.Fatalf("unexpected get request: %+v", req)
	}
	if req.headerValue("Remove-Me") != "" || !strings.Contains(req.URI, "q=1") {
		t.Fatalf("header removal or query failed: %+v", req)
	}
	responseBody, err := malleableTransformApply(profile.HTTPGetTransactions[0].Server.Output, []byte("tasks"))
	if err != nil {
		t.Fatal(err)
	}
	tasks, err := profile.parseGetResponse("", &malleableHTTPResponse{StatusCode: 200, Body: responseBody})
	if err != nil {
		t.Fatal(err)
	}
	if string(tasks) != "tasks" {
		t.Fatalf("tasks mismatch: %q", tasks)
	}
	post, err := profile.buildPostRequest("", []byte("sid"), []byte("out"))
	if err != nil {
		t.Fatal(err)
	}
	if post.Method != "POST" || !strings.Contains(post.URI, "id=c2lk") || len(post.Body) == 0 {
		t.Fatalf("unexpected post request: %+v", post)
	}
}

func TestMalleableProfileKeepsEmptyHeaderParameterAndUserAgent(t *testing.T) {
	profile, err := parseMalleableProfile(`
set useragent "";
http-get {
    set uri "/stage";
    client {
        header "X-Empty" "";
        parameter "blank" "";
        metadata {
            base64;
            print;
        }
    }
}`)
	if err != nil {
		t.Fatal(err)
	}
	req, err := profile.buildGetRequest("", []byte("meta"))
	if err != nil {
		t.Fatal(err)
	}
	if !profile.UserAgentSet {
		t.Fatal("empty useragent setting was not preserved")
	}
	if !malleableTestContainsString(req.Headers, "User-Agent: ") || !malleableTestContainsString(req.Headers, "X-Empty: ") {
		t.Fatalf("empty headers not preserved: %q", req.Headers)
	}
	if !strings.Contains(req.URI, "?blank=") {
		t.Fatalf("empty parameter not preserved in URI: %q", req.URI)
	}
}

func TestMalleableParseGetResponseHeaderIsCaseSensitiveLikeCXX(t *testing.T) {
	profile, err := parseMalleableProfile(`
http-get {
    set uri "/stage";
    client {}
    server {
        output {
            base64;
            header "x-task";
        }
    }
}`)
	if err != nil {
		t.Fatal(err)
	}
	headerValue, err := malleableTransformApply(profile.HTTPGetTransactions[0].Server.Output, []byte("tasks"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := profile.parseGetResponse("", &malleableHTTPResponse{
		StatusCode: 200,
		Headers:    []string{"X-Task: " + string(headerValue)},
	}); err == nil {
		t.Fatal("case-mismatched response header should not match C++ strncmp behavior")
	}
	tasks, err := profile.parseGetResponse("", &malleableHTTPResponse{
		StatusCode: 200,
		Headers:    []string{"x-task: " + string(headerValue)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(tasks) != "tasks" {
		t.Fatalf("tasks mismatch: %q", tasks)
	}
}

func TestMalleableParseGetResponsePreservesEmptyHeaderValue(t *testing.T) {
	profile, err := parseMalleableProfile(`
http-get {
    set uri "/stage";
    client {}
    server {
        output {
            header "X-Task";
        }
    }
}`)
	if err != nil {
		t.Fatal(err)
	}
	tasks, err := profile.parseGetResponse("", &malleableHTTPResponse{
		StatusCode: 200,
		Headers:    []string{"X-Task: "},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 0 {
		t.Fatalf("tasks = %q, want empty", tasks)
	}
}

func TestMalleableParseGetResponseTruncatesAtNULLikeCXXCString(t *testing.T) {
	profile, err := parseMalleableProfile(`
http-get "body" {
    set uri "/body";
    client {}
    server {
        output {
            print;
        }
    }
}
http-get "header" {
    set uri "/header";
    client {}
    server {
        output {
            header "X-Task";
        }
    }
}`)
	if err != nil {
		t.Fatal(err)
	}
	bodyTasks, err := profile.parseGetResponse("body", &malleableHTTPResponse{
		StatusCode: 200,
		Body:       []byte("task-a\x00task-b"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(bodyTasks) != "task-a" {
		t.Fatalf("body tasks = %q, want C-string truncation", bodyTasks)
	}
	headerTasks, err := profile.parseGetResponse("header", &malleableHTTPResponse{
		StatusCode: 200,
		Headers:    []string{"X-Task: task-c\x00task-d"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(headerTasks) != "task-c" {
		t.Fatalf("header tasks = %q, want C-string truncation", headerTasks)
	}
}

func malleableTestContainsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func TestMalleableFindVariantForURI(t *testing.T) {
	profile, err := parseMalleableProfile(`
http-get "short" { set uri "/a"; client {} }
http-get "long" { set uri "/abc"; client {} }
`)
	if err != nil {
		t.Fatal(err)
	}
	if got := profile.findVariantForURI(profile.HTTPGetTransactions, "/abcdef"); got != "long" {
		t.Fatalf("variant mismatch: %q", got)
	}
}
