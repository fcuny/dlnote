package dlnote

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	json "encoding/json/v2"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"

	"fcuny.net/dlnote/internal/elftest"
)

// TestReferenceTools builds shared libraries with the macro from systemd, and
// compares Read with dlopen-notes and systemd-analyze. It needs clang, lld,
// pyelftools and systemd-analyze. README.md says how to run it.
func TestReferenceTools(t *testing.T) {
	needReferenceTools(t)
	want := []Dep{
		{[]string{"libfoo.so.1", "libfoo.so.0"}, "foo", "Enables foo", Required},
		{[]string{"libbar.so.2"}, "bar", "Enables <bar> & more", Suggested},
		{[]string{"libbaz.so.3"}, "bar", "Enables <bar> & more", Recommended},
	}
	targets := []struct {
		triple string
		class  elf.Class
		data   elf.Data
	}{
		{"x86_64-linux-gnu", elf.ELFCLASS64, elf.ELFDATA2LSB},
		{"aarch64-linux-gnu", elf.ELFCLASS64, elf.ELFDATA2LSB},
		{"riscv64-linux-gnu", elf.ELFCLASS64, elf.ELFDATA2LSB},
		{"s390x-linux-gnu", elf.ELFCLASS64, elf.ELFDATA2MSB},
		{"powerpc64-linux-gnu", elf.ELFCLASS64, elf.ELFDATA2MSB},
		{"i686-linux-gnu", elf.ELFCLASS32, elf.ELFDATA2LSB},
		{"armv7-linux-gnueabihf", elf.ELFCLASS32, elf.ELFDATA2LSB},
		{"powerpc-linux-gnu", elf.ELFCLASS32, elf.ELFDATA2MSB},
	}
	for _, target := range targets {
		t.Run(target.triple, func(t *testing.T) {
			lib := filepath.Join(t.TempDir(), "libnotes.so")
			output(t, "clang", "--target="+target.triple, "-ffreestanding", "-fPIC", "-shared", "-nostdlib",
				"-fuse-ld=lld", "-o", lib, "testdata/reference/notes.c")

			f, err := elf.Open(lib)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if f.Class != target.class || f.Data != target.data {
				t.Fatalf("clang built %v %v, want %v %v", f.Class, f.Data, target.class, target.data)
			}
			got, err := Read(f)
			if err != nil {
				t.Fatal(err)
			}
			if wantMeta := (&Metadata{Deps: want, Notes: 3}); !reflect.DeepEqual(got, wantMeta) {
				t.Errorf("Read:\ngot  %+v\nwant %+v", got, wantMeta)
			}

			if reference := dlopenNotes(t, lib); !reflect.DeepEqual(got.Deps, reference) {
				t.Errorf("dlopen-notes disagrees:\ngot  %+v\nwant %+v", got.Deps, reference)
			}
			if reference := systemdAnalyze(t, lib); !reflect.DeepEqual(got.Deps, reference) {
				t.Errorf("systemd-analyze disagrees:\ngot  %+v\nwant %+v", got.Deps, reference)
			}
		})
	}
}

// TestReferenceWarnings checks that the tools named in a Warning do ignore
// the note.
func TestReferenceWarnings(t *testing.T) {
	needReferenceTools(t)
	tests := []struct {
		name                        string
		chunk                       elftest.Chunk
		warnings                    []Warning
		dlopenNotes, systemdAnalyze bool // whether the tool sees the note
	}{
		{"no warning", elftest.Chunk{Section: sectionName, Data: le(fooJSON)}, nil, true, true},
		{"section only", elftest.Chunk{Section: sectionName, NoSegment: true, Data: le(fooJSON)}, []Warning{NoSegment}, true, false},
		{"segment only", elftest.Chunk{Data: le(fooJSON)}, []Warning{NoSection}, false, true},
		{"another owner", elftest.Chunk{Section: sectionName, Data: elftest.Note(binary.LittleEndian, "Go", noteType, fooJSON+"\x00")}, []Warning{WrongOwner}, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := elftest.File{Chunks: []elftest.Chunk{tt.chunk}}
			m, err := read(t, file)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(m.Warnings, tt.warnings) {
				t.Errorf("got warnings %q, want %q", m.Warnings, tt.warnings)
			}
			path := filepath.Join(t.TempDir(), "lib.so")
			if err := os.WriteFile(path, file.Bytes(), 0o755); err != nil {
				t.Fatal(err)
			}
			if sees := len(dlopenNotes(t, path)) > 0; sees != tt.dlopenNotes {
				t.Errorf("dlopen-notes sees the note: %v, want %v", sees, tt.dlopenNotes)
			}
			if sees := len(systemdAnalyze(t, path)) > 0; sees != tt.systemdAnalyze {
				t.Errorf("systemd-analyze sees the note: %v, want %v", sees, tt.systemdAnalyze)
			}
		})
	}
}

// needReferenceTools skips the test if a tool is missing. If
// DLNOTE_REFERENCE_TESTS is set, as in CI, it fails the test instead, so that
// the comparison can't stop running unnoticed.
func needReferenceTools(t *testing.T) {
	t.Helper()
	missing := t.Skipf
	if os.Getenv("DLNOTE_REFERENCE_TESTS") != "" {
		missing = t.Fatalf
	}
	for _, tool := range []string{"clang", "ld.lld", "systemd-analyze"} {
		if _, err := exec.LookPath(tool); err != nil {
			missing("%v", err)
		}
	}
	if out, err := exec.Command("python3", "-c", "import elftools").CombinedOutput(); err != nil {
		missing("no pyelftools: %v\n%s", err, out)
	}
}

func dlopenNotes(t *testing.T, path string) []Dep {
	t.Helper()
	out := output(t, "python3", "testdata/reference/dlopen-notes.py", path)
	_, out, _ = bytes.Cut(out, []byte("\n")) // "# FILE"
	return parseDeps(t, out)
}

func systemdAnalyze(t *testing.T, path string) []Dep {
	t.Helper()
	out, err := exec.Command("systemd-analyze", "dlopen-metadata", "--json=short", path).CombinedOutput()
	if err != nil && bytes.Contains(out, []byte("does not contain any .note.dlopen sections")) {
		return nil
	}
	if err != nil {
		t.Fatalf("systemd-analyze: %v\n%s", err, out)
	}
	return parseDeps(t, out)
}

func parseDeps(t *testing.T, b []byte) []Dep {
	t.Helper()
	var deps []Dep
	if err := json.Unmarshal(b, &deps); err != nil {
		t.Fatalf("%v in %q", err, b)
	}
	return deps
}

func output(t *testing.T, name string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v: %v\n%s", cmd, err, &stderr)
	}
	return out
}
