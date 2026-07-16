package main

import (
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func TestRuntimeImportsStayPlatformAgnostic(t *testing.T) {
	banned := map[string]string{
		"os/user": "user database lookups are platform-specific",
		"runtime": "runtime OS/arch branching is excluded",
		"syscall": "syscall is OS-specific",
		"unsafe":  "unsafe is excluded from the native Go runtime",
	}
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	for _, pkg := range pkgs {
		for filename, file := range pkg.Files {
			if strings.HasSuffix(filename, "_test.go") {
				continue
			}
			for _, imported := range file.Imports {
				path := strings.Trim(imported.Path.Value, `"`)
				if reason, ok := banned[path]; ok {
					t.Fatalf("%s imports %q: %s", filename, path, reason)
				}
				for bannedPrefix, reason := range map[string]string{
					"runtime/": "runtime OS/arch branching is excluded",
					"syscall/": "syscall is OS-specific",
				} {
					if strings.HasPrefix(path, bannedPrefix) {
						t.Fatalf("%s imports %q: %s", filename, path, reason)
					}
				}
				pkg, err := build.Default.Import(path, ".", build.FindOnly)
				if err != nil {
					t.Fatalf("%s imports unresolved package %q: %v", filename, path, err)
				}
				if !pkg.Goroot {
					t.Fatalf("%s imports non-stdlib package %q", filename, path)
				}
			}
		}
	}
}

func TestRuntimeGoModHasNoExternalDependencies(t *testing.T) {
	data, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		for _, directive := range []string{"require", "replace", "exclude"} {
			if line == directive || strings.HasPrefix(line, directive+" ") || strings.HasPrefix(line, directive+"(") {
				t.Fatalf("runtime go.mod must stay stdlib-only; found directive: %q", line)
			}
		}
	}
}

func TestPortNotesDocumentImportBoundary(t *testing.T) {
	notes, err := os.ReadFile("../../golang_port.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(notes)
	for _, want := range []string{
		"no `syscall`, `runtime`, `unsafe`, `os/user`, `github.com/*`, or `golang.org/*` imports",
		"all non-test runtime imports resolve to the Go standard library",
		"`os`, `path/filepath`, and `os/exec` are allowed for portable stdlib file/process behavior",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("golang_port.md does not document import boundary %q", want)
		}
	}
}

func TestPortNotesDocumentExcludedCommandBoundary(t *testing.T) {
	notes, err := os.ReadFile("../../golang_port.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(notes)
	for _, want := range []string{
		"User/process discovery: `getuid` and `ps list`",
		"`ps run`, `ps kill`, and the process-job controller are ported",
		"Interactive shell/PTTY",
		"`COMMAND_SHELL_CLOSE` and misspelled `COMMAND_SHELL_ACEPT` remain header constants",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("golang_port.md does not document exclusion boundary %q", want)
		}
	}
}
