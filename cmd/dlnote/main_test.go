package main

import (
	"bytes"
	"encoding/binary"
	json "encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fcuny.net/dlnote/internal/elftest"
)

func write(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(name, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func note(json string) elftest.Chunk {
	return elftest.Chunk{Section: ".note.dlopen", Data: elftest.Note(binary.LittleEndian, "FDO", 0x407c0c0a, json+"\x00")}
}

func TestRun(t *testing.T) {
	t.Chdir(t.TempDir())
	const deps = `[{"soname":["libfoo.so.1","libfoo.so.0"],"feature":"foo","description":"Enables foo","priority":"suggested"},{"soname":["libbar.so.2"]}]`
	sectionOnly := note(deps)
	sectionOnly.NoSegment = true
	write(t, "good", elftest.File{Chunks: []elftest.Chunk{note(deps)}}.Bytes())
	write(t, "empty", elftest.File{Chunks: []elftest.Chunk{note(`[]`)}}.Bytes())
	write(t, "none", elftest.File{}.Bytes())
	write(t, "hidden", elftest.File{Chunks: []elftest.Chunk{sectionOnly}}.Bytes())
	write(t, "malformed", elftest.File{Chunks: []elftest.Chunk{note(`[{}]`)}}.Bytes())
	write(t, "text", []byte("#!/bin/sh\n"))

	const table = `  SONAME                     PRIORITY     FEATURE  DESCRIPTION
  libfoo.so.1 | libfoo.so.0  suggested    foo      Enables foo
  libbar.so.2                recommended  -        -
`
	const depsJSON = `[{"soname":["libfoo.so.1","libfoo.so.0"],"feature":"foo","description":"Enables foo","priority":"suggested"},{"soname":["libbar.so.2"],"priority":"recommended"}]`

	tests := []struct {
		args   string
		code   int
		stdout string // exact
		stderr string // substring; empty means no output
	}{
		{"read good", 0, "good:\n" + table, ""},
		{"read empty", 0, "empty: the dlopen note lists no dependencies\n", ""},
		{"read none", 1, "none: no dlopen note\n", ""},
		{"read hidden", 0, "hidden:\n" + table, "hidden: warning: no PT_NOTE"},
		{"read malformed", 2, "", "malformed: dlopen note at offset"},
		{"read text", 2, "", "dlnote: text: "},
		{"read missing", 2, "", "dlnote: missing: no such file"},
		{"read none good", 1, "none: no dlopen note\ngood:\n" + table, ""},
		{"read missing none", 2, "none: no dlopen note\n", "missing"},
		{"read --json good", 0, `{"file":"good","notes":1,"deps":` + depsJSON + `,"warnings":[]}` + "\n", ""},
		{"read --json empty none", 1, `{"file":"empty","notes":1,"deps":[],"warnings":[]}
{"file":"none","notes":0,"deps":[],"warnings":[]}
`, ""},
		{"read", 2, "", "at least one binary"},
		{"read --bad good", 2, "", "not defined"},
		{"read --help", 0, usage, ""},
		{"--help", 0, usage, ""},
		{"", 2, "", "usage:"},
		{"write good", 2, "", `unknown command "write"`},
	}
	for _, tt := range tests {
		t.Run(tt.args, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(strings.Fields(tt.args), &stdout, &stderr); code != tt.code {
				t.Errorf("exit code %d, want %d", code, tt.code)
			}
			if stdout.String() != tt.stdout {
				t.Errorf("stdout:\n%s\nwant:\n%s", &stdout, tt.stdout)
			}
			if tt.stderr == "" && stderr.Len() > 0 || !strings.Contains(stderr.String(), tt.stderr) {
				t.Errorf("stderr %q, want %q", &stderr, tt.stderr)
			}
		})
	}
}

func TestRunCheck(t *testing.T) {
	t.Chdir(t.TempDir())
	exe := func(needed ...string) elftest.File {
		return elftest.File{Dynamic: &elftest.Dynamic{PIE: true, Needed: needed}}
	}
	lib := func(needed ...string) elftest.File {
		return elftest.File{Dynamic: &elftest.Dynamic{Needed: needed}}
	}
	dlopen := func(f elftest.File, json string) elftest.File {
		f.Chunks = append(f.Chunks, note(json))
		return f
	}
	const optional = `[{"soname":["libx.so.2","libx.so.1"],"feature":"x"}]`
	for name, f := range map[string]elftest.File{
		"good/bin/a":              exe("liba.so"),
		"good/lib/liba.so":        lib(),
		"warnings/bin/a":          dlopen(exe(), optional),
		"warnings/lib/plugin.so":  lib("liba.so"),
		"missing/bin/a":           exe("liba.so", "libb.so"),
		"missing/bin/b":           exe("liba.so"),
		"missing/lib/liba.so":     lib("libc.so"),
		"required/bin/a":          dlopen(exe(), `[{"soname":["libx.so.1"],"priority":"required"}]`),
		"hostile/bin/a\x1b[2J":    exe("lib\x1b[31m.so"),
		"invalid/bin/a":           exe("lib\xff.so"),
		"unreadable/bin/a":        exe("liba.so"),
		"many/bin/a":              dlopen(exe(), `[{"soname":["liba.so"],"feature":"x"},{"soname":["liba.so"],"feature":"y"}]`),
		"many/bin/b":              dlopen(exe(), `[{"soname":["liba.so"]}]`),
		"many/bin/c":              dlopen(exe(), `[{"soname":["liba.so"]}]`),
		"many/bin/d":              dlopen(exe(), `[{"soname":["liba.so"],"priority":"suggested"}]`),
		"many/bin/e":              dlopen(exe(), `[{"soname":["liba.so"],"priority":"suggested"}]`),
		"optional/bin/a":          dlopen(exe(), optional),
		"optional/lib/libx.so.1":  lib("liba.so"),
		"unreadable/bin/bad-note": dlopen(exe(), `[{}]`),
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		write(t, name, f.Bytes())
	}
	if err := os.Mkdir("empty", 0o755); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		args   string
		code   int
		stdout string // exact
		stderr string // substring; empty means no output
	}{
		{"--root good", 0, "checked 1 executables and 1 libraries: 0 missing, 0 warnings\n", ""},
		{"--root warnings", 0, `warning: liba.so (no executable loads the files that need it), needed by /lib/plugin.so
warning: libx.so.2 | libx.so.1 (dlopen, recommended), needed by /bin/a
checked 1 executables and 1 libraries: 0 missing, 2 warnings
`, ""},
		{"--root missing", 1, `missing: libb.so, needed by /bin/a
missing: libc.so, needed by /lib/liba.so
checked 2 executables and 1 libraries: 2 missing, 0 warnings
`, ""},
		{"--root required", 1, `missing: libx.so.1 (dlopen, required), needed by /bin/a
checked 1 executables and 0 libraries: 1 missing, 0 warnings
`, ""},
		{"--root hostile", 1, `missing: "lib\x1b[31m.so", needed by "/bin/a\x1b[2J"
checked 1 executables and 0 libraries: 1 missing, 0 warnings
`, ""},
		{"--root many", 0, `warning: liba.so (dlopen, recommended), needed by /bin/a, /bin/b, /bin/c and 2 more
checked 5 executables and 0 libraries: 0 missing, 1 warnings
`, ""},
		{"--root optional", 0, `warning: liba.so (behind an optional dependency), needed by /lib/libx.so.1
checked 1 executables and 1 libraries: 0 missing, 1 warnings
`, ""},
		{"--root unreadable", 2, `missing: liba.so, needed by /bin/a
checked 1 executables and 0 libraries: 1 missing, 0 warnings
`, "dlnote: /bin/bad-note: dlopen note"},
		{"--root missing --provided libb.* --provided libc.so", 0, "checked 2 executables and 1 libraries: 0 missing, 0 warnings\n", ""},
		{"--root missing --skip /lib", 1, `missing: liba.so, needed by /bin/a, /bin/b
missing: libb.so, needed by /bin/a
checked 2 executables and 0 libraries: 2 missing, 0 warnings
`, ""},
		{"--root missing --skip /nowhere", 2, "", "skip: /nowhere: "},
		{"--root missing --skip=", 2, "", "empty value"},
		{"--root missing --provided [", 2, "", "pattern"},
		{"--root good --json", 0, `{"executables":1,"libraries":1,"findings":[],"errors":[]}` + "\n", ""},
		{"--root missing --json", 1, `{"executables":2,"libraries":1,"findings":[` +
			`{"soname":["libb.so"],"warning":false,"files":[{"path":"/bin/a","warning":false,"executables":["/bin/a"]}]},` +
			`{"soname":["libc.so"],"warning":false,"files":[{"path":"/lib/liba.so","warning":false,"executables":["/bin/a","/bin/b"]}]}` +
			`],"errors":[]}` + "\n", ""},
		{"--root warnings --json", 0, `{"executables":1,"libraries":1,"findings":[` +
			`{"soname":["liba.so"],"warning":true,"files":[{"path":"/lib/plugin.so","warning":true,"executables":[]}]},` +
			`{"soname":["libx.so.2","libx.so.1"],"warning":true,"files":[{"path":"/bin/a","warning":true,"feature":"x","priority":"recommended","executables":["/bin/a"]}]}` +
			`],"errors":[]}` + "\n", ""},
		{"--root invalid --json", 1, `{"executables":1,"libraries":0,"findings":[` +
			`{"soname":["lib` + "\uFFFD" + `.so"],"warning":false,"files":[{"path":"/bin/a","warning":false,"executables":["/bin/a"]}]}` +
			`],"errors":[]}` + "\n", ""},
		{"--root empty --json", 2, "", "no ELF executable or library"},
		{"--root empty", 2, "", "no ELF executable or library"},
		{"--root nowhere", 2, "", "no such file"},
		{"--root good/bin/a", 2, "", "not a directory"},
		{"--root good good", 2, "", "takes only options"},
		{"good", 2, "", "needs --root DIR"},
		{"", 2, "", "needs --root DIR"},
		{"--help", 0, usage, ""},
	}
	for _, tt := range tests {
		t.Run(tt.args, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(append([]string{"check"}, strings.Fields(tt.args)...), &stdout, &stderr); code != tt.code {
				t.Errorf("exit code %d, want %d", code, tt.code)
			}
			if stdout.String() != tt.stdout {
				t.Errorf("stdout:\n%s\nwant:\n%s", &stdout, tt.stdout)
			}
			if tt.stderr == "" && stderr.Len() > 0 || !strings.Contains(stderr.String(), tt.stderr) {
				t.Errorf("stderr %q, want %q", &stderr, tt.stderr)
			}
		})
	}
}

// TestRunCheckJSONErrors checks that the findings survive an unreadable file.
func TestRunCheckJSONErrors(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("bin", 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, "bin/a", elftest.File{Dynamic: &elftest.Dynamic{PIE: true, Needed: []string{"liba.so"}}}.Bytes())
	write(t, "bin/b", elftest.File{Chunks: []elftest.Chunk{note(`null`)}}.Bytes())
	var stdout, stderr bytes.Buffer
	if code := run([]string{"check", "--root", ".", "--json"}, &stdout, &stderr); code != exitError {
		t.Errorf("exit code %d, want %d", code, exitError)
	}
	var got struct {
		Findings []struct{ Soname []string }
		Errors   []string
	}
	if err := json.Unmarshal(stdout.Bytes(), &got, json.MatchCaseInsensitiveNames(true)); err != nil {
		t.Fatal(err)
	}
	if len(got.Findings) != 1 || got.Findings[0].Soname[0] != "liba.so" {
		t.Errorf("findings %+v, want liba.so", got.Findings)
	}
	if len(got.Errors) != 1 || !strings.HasPrefix(got.Errors[0], "/bin/b: ") || !strings.Contains(stderr.String(), got.Errors[0]) {
		t.Errorf("errors %q and stderr %q, want one error for /bin/b in both", got.Errors, &stderr)
	}
}
