package check

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	"fcuny.net/dlnote/internal/elftest"
)

// file builds an ELF file from words: "exe" makes it an executable, a word
// with "=" sets a field, and any other word is a DT_NEEDED entry. The optional
// second argument is the JSON of a dlopen note.
func file(spec string, note ...string) *fstest.MapFile {
	f := elftest.File{Dynamic: &elftest.Dynamic{}}
	for _, word := range strings.Fields(spec) {
		key, value, _ := strings.Cut(word, "=")
		switch key {
		case "exe":
			f.Dynamic.PIE = true
		case "interp":
			f.Interp = value
		case "soname":
			f.Dynamic.Soname = value
		case "rpath":
			f.Dynamic.Rpath = value
		case "runpath":
			f.Dynamic.Runpath = value
		default:
			f.Dynamic.Needed = append(f.Dynamic.Needed, word)
		}
	}
	for _, n := range note {
		f.Chunks = append(f.Chunks, elftest.Chunk{
			Section: ".note.dlopen", Data: elftest.Note(binary.LittleEndian, "FDO", 0x407c0c0a, n+"\x00"),
		})
	}
	return elfFile(f)
}

func elfFile(f elftest.File) *fstest.MapFile { return &fstest.MapFile{Data: f.Bytes(), Mode: 0o755} }

func link(target string) *fstest.MapFile {
	return &fstest.MapFile{Data: []byte(target), Mode: fs.ModeSymlink | 0o777}
}

func text(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s), Mode: 0o644} }

// summary puts each file of each finding on a line: severity, file, sonames,
// executables.
func summary(r *Report) []string {
	var lines []string
	for _, finding := range r.Findings {
		for _, f := range finding.Files {
			severity := "fail"
			if f.Warning {
				severity = "warn"
			}
			lines = append(lines, fmt.Sprintf("%s %s %s %s",
				severity, f.Path, strings.Join(finding.Soname, "|"), strings.Join(f.Executables, ",")))
		}
	}
	return lines
}

func TestRun(t *testing.T) {
	const (
		required    = `[{"soname":["libx.so.2","libx.so.1"],"priority":"required"}]`
		recommended = `[{"soname":["libx.so.2","libx.so.1"]}]`
		suggested   = `[{"soname":["libx.so.2","libx.so.1"],"priority":"suggested"}]`
	)
	tests := []struct {
		name string
		fs   fstest.MapFS
		want []string
	}{
		// Severity.
		{"nothing missing", fstest.MapFS{"bin/a": file("exe liba.so"), "lib/liba.so": file("")}, nil},
		{"missing needed", fstest.MapFS{"bin/a": file("exe liba.so")}, []string{"fail /bin/a liba.so /bin/a"}},
		{"missing needed of a library", fstest.MapFS{
			"bin/a": file("exe liba.so"), "bin/b": file("exe liba.so"), "lib/liba.so": file("libb.so"),
		}, []string{"fail /lib/liba.so libb.so /bin/a,/bin/b"}},
		{"missing required", fstest.MapFS{"bin/a": file("exe", required)}, []string{"fail /bin/a libx.so.2|libx.so.1 /bin/a"}},
		{"missing recommended", fstest.MapFS{"bin/a": file("exe", recommended)}, []string{"warn /bin/a libx.so.2|libx.so.1 /bin/a"}},
		{"missing suggested", fstest.MapFS{"bin/a": file("exe", suggested)}, []string{"warn /bin/a libx.so.2|libx.so.1 /bin/a"}},
		{"an available alternative", fstest.MapFS{"bin/a": file("exe", required), "lib/libx.so.1": file("")}, nil},
		{"missing required of a library", fstest.MapFS{
			"bin/a": file("exe liba.so"), "lib/liba.so": file("", required),
		}, []string{"fail /lib/liba.so libx.so.2|libx.so.1 /bin/a"}},
		{"needed by a required dependency", fstest.MapFS{
			"bin/a": file("exe", required), "lib/libx.so.1": file("liby.so"),
		}, []string{"fail /lib/libx.so.1 liby.so /bin/a"}},
		{"needed by a recommended dependency", fstest.MapFS{
			"bin/a": file("exe", recommended), "lib/libx.so.1": file("liby.so"),
		}, []string{"warn /lib/libx.so.1 liby.so /bin/a"}},
		{"required by a recommended dependency", fstest.MapFS{
			"bin/a": file("exe", `[{"soname":["liba.so"]}]`), "lib/liba.so": file("", required),
		}, []string{"warn /lib/liba.so libx.so.2|libx.so.1 /bin/a"}},
		{"both recommended and required", fstest.MapFS{
			"bin/a": file("exe", recommended, required), "lib/libx.so.1": file("liby.so"),
		}, []string{"fail /lib/libx.so.1 liby.so /bin/a"}},
		{"recommended by one executable, needed by another", fstest.MapFS{
			"bin/a": file("exe", recommended), "bin/b": file("exe libx.so.1"), "lib/libx.so.1": file("liby.so"),
		}, []string{"fail /lib/libx.so.1 liby.so /bin/a,/bin/b"}},
		{"failures come first", fstest.MapFS{
			"bin/a": file("exe", recommended), "bin/b": file("exe libb.so"),
		}, []string{"fail /bin/b libb.so /bin/b", "warn /bin/a libx.so.2|libx.so.1 /bin/a"}},

		// Libraries that no executable loads.
		{"plugin", fstest.MapFS{"bin/a": file("exe"), "lib/p/p.so": file("liba.so", required)},
			[]string{"warn /lib/p/p.so liba.so ", "warn /lib/p/p.so libx.so.2|libx.so.1 "}},
		{"a library with an interpreter is not an executable", fstest.MapFS{
			"lib/libc.so.6": file("interp=/lib/ld.so soname=libc.so.6 liba.so"),
		}, []string{"warn /lib/libc.so.6 liba.so "}},
		{"an executable without DF_1_PIE", fstest.MapFS{"bin/a": file("interp=/lib/ld.so liba.so")},
			[]string{"fail /bin/a liba.so /bin/a"}},
		{"ET_EXEC", fstest.MapFS{"bin/a": elfFile(elftest.File{Type: elf.ET_EXEC, Dynamic: &elftest.Dynamic{Needed: []string{"liba.so"}}})},
			[]string{"fail /bin/a liba.so /bin/a"}},

		// Libraries that are already loaded.
		{"loaded by the executable through its RUNPATH", fstest.MapFS{
			"bin/a": file("exe runpath=/opt liba.so libb.so"), "opt/liba.so": file("libb.so"), "opt/libb.so": file(""),
		}, nil},
		{"loaded under its soname", fstest.MapFS{
			"bin/a": file("exe runpath=/opt liba.so libb.so"), "opt/liba.so": file("soname=liba.so.1"), "opt/libb.so": file("liba.so.1"),
		}, nil},
		{"a cycle", fstest.MapFS{
			"bin/a": file("exe liba.so"), "lib/liba.so": file("libb.so"), "lib/libb.so": file("liba.so"),
		}, nil},

		// Search path.
		{"all default directories", fstest.MapFS{
			"bin/a":      file("exe l1 l2 l3 l4 l5 l6"),
			"lib/l1":     file(""),
			"usr/lib/l2": file(""), "lib64/l3": file(""), "usr/lib64/l4": file(""),
			"lib/x86_64-linux-gnu/l5": file(""), "usr/lib/x86_64-linux-gnu/l6": file(""),
		}, nil},
		{"another directory", fstest.MapFS{"bin/a": file("exe liba.so"), "opt/liba.so": file("")}, []string{"fail /bin/a liba.so /bin/a"}},
		{"RUNPATH does not apply to the libraries of a library", fstest.MapFS{
			"bin/a": file("exe runpath=/opt liba.so"), "opt/liba.so": file("libb.so"), "opt/libb.so": file(""),
		}, []string{"fail /opt/liba.so libb.so /bin/a"}},
		{"RPATH applies to the libraries of a library", fstest.MapFS{
			"bin/a": file("exe rpath=/opt liba.so"), "opt/liba.so": file("libb.so"), "opt/libb.so": file(""),
		}, nil},
		{"an object with a RUNPATH ignores RPATH", fstest.MapFS{
			"bin/a": file("exe rpath=/opt liba.so"), "opt/liba.so": file("runpath=/x libb.so"), "opt/libb.so": file(""),
		}, []string{"fail /opt/liba.so libb.so /bin/a"}},
		{"RUNPATH applies to dlopen", fstest.MapFS{"bin/a": file("exe runpath=/x:/opt", required), "opt/libx.so.1": file("")}, nil},
		{"$ORIGIN", fstest.MapFS{
			"opt/bin/a": file("exe runpath=$ORIGIN/../lib liba.so"), "opt/lib/liba.so": file("runpath=${ORIGIN} libb.so"), "opt/lib/libb.so": file(""),
		}, nil},
		{"$ORIGIN is the directory of the symlink", fstest.MapFS{
			"bin/a": file("exe liba.so"), "lib/liba.so": link("../opt/liba.so"),
			"opt/liba.so": file("runpath=$ORIGIN/p libb.so"), "lib/p/libb.so": file(""),
		}, nil},
		{"relative RUNPATH and other variables", fstest.MapFS{
			"bin/a": file("exe runpath=opt:$LIB liba.so"), "opt/liba.so": file(""), "$LIB/liba.so": file(""),
		}, []string{"fail /bin/a liba.so /bin/a"}},
		{"needed by path", fstest.MapFS{"bin/a": file("exe /opt/liba.so /opt/libb.so"), "opt/liba.so": file("")},
			[]string{"fail /bin/a /opt/libb.so /bin/a"}},
		{"ld.so.conf", fstest.MapFS{
			"bin/a":                   file("exe liba.so libb.so"),
			"etc/ld.so.conf":          text("# comment\ninclude ld.so.conf.d/*.conf\n/opt/a # comment\n"),
			"etc/ld.so.conf.d/b.conf": text("/opt/b\ninclude /etc/ld.so.conf\n"),
			"etc/ld.so.conf.d/c.txt":  text("/opt/c\n"),
			"opt/a/liba.so":           file(""), "opt/b/libb.so": file(""),
		}, nil},
		{"include without a match", fstest.MapFS{"bin/a": file("exe"), "etc/ld.so.conf": text("include /missing/*.conf\n")}, nil},

		// What counts as the library.
		{"another class", fstest.MapFS{
			"bin/a": file("exe liba.so"), "lib/liba.so": elfFile(elftest.File{Class: elf.ELFCLASS32}),
		}, []string{"fail /bin/a liba.so /bin/a"}},
		{"another machine", fstest.MapFS{
			"bin/a": file("exe liba.so"), "lib/liba.so": elfFile(elftest.File{Machine: elf.EM_AARCH64}),
		}, []string{"fail /bin/a liba.so /bin/a"}},
		{"the search continues after another machine", fstest.MapFS{
			"bin/a": file("exe liba.so"), "lib64/liba.so": elfFile(elftest.File{Machine: elf.EM_AARCH64}), "usr/lib/liba.so": file(""),
		}, nil},
		{"a linker script", fstest.MapFS{"bin/a": file("exe liba.so"), "lib/liba.so": text("GROUP ( /lib/liba.so.1 )")},
			[]string{"fail /bin/a liba.so /bin/a"}},

		// Symlinks.
		{"usr merge with absolute links", fstest.MapFS{
			"lib64": link("/usr/lib64"), "usr/bin/a": file("exe liba.so"),
			"usr/lib64/liba.so": link("/usr/lib64/liba.so.1"), "usr/lib64/liba.so.1": file(""),
		}, nil},
		{"dot dot stops at the root", fstest.MapFS{
			"bin/a": file("exe liba.so"), "lib/liba.so": link("../../../../opt/liba.so"), "opt/liba.so": file(""),
		}, nil},
		{"dot dot after a directory link", fstest.MapFS{
			"bin/a": file("exe runpath=/x/../lib liba.so"), "x": link("/opt/y"), "opt/y/z": text(""), "opt/lib/liba.so": file(""),
		}, nil},
		{"dangling link", fstest.MapFS{"bin/a": file("exe liba.so"), "lib/liba.so": link("liba.so.1")},
			[]string{"fail /bin/a liba.so /bin/a"}},
		{"link loop", fstest.MapFS{"bin/a": file("exe liba.so"), "lib/liba.so": link("/lib/liba.so")},
			[]string{"fail /bin/a liba.so /bin/a"}},

		{"files under proc", fstest.MapFS{"bin/a": file("exe"), "proc/a": file("exe liba.so"), "x/proc/b": file("exe libb.so")},
			[]string{"fail /x/proc/b libb.so /x/proc/b"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := Run(tt.fs, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if len(r.Errors) > 0 {
				t.Errorf("errors: %v", r.Errors)
			}
			if got := summary(r); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestRunErrors(t *testing.T) {
	stripped := elftest.File{NoSectionHeaders: true, Dynamic: &elftest.Dynamic{Needed: []string{"liba.so"}}}
	r, err := Run(fstest.MapFS{
		"bin/a":         file("exe libb.so"),
		"bin/malformed": text(elf.ELFMAG + "garbage"),
		"bin/note":      file("exe", `[{}]`),
		"bin/stripped":  elfFile(stripped),
		"bin/object":    elfFile(elftest.File{Type: elf.ET_REL}),
		"bin/short":     text("\x7f"),
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, err := range r.Errors {
		file, _, _ := strings.Cut(err.Error(), ":")
		got = append(got, file)
	}
	if want := []string{"/bin/malformed", "/bin/note", "/bin/stripped"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got errors %q, want them for %q", r.Errors, want)
	}
	// The other files are still checked.
	if got, want := summary(r), []string{"fail /bin/a libb.so /bin/a"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestRunNothingToCheck(t *testing.T) {
	for _, fsys := range []fs.FS{fstest.MapFS{}, fstest.MapFS{"etc/passwd": text("root")}, os.DirFS("/does/not/exist")} {
		if r, err := Run(fsys, Options{}); err == nil {
			t.Errorf("got %+v, want an error", r)
		}
	}
}

// TestRunStaysInRoot checks a real directory whose symlinks lead to a library
// that exists only outside of it.
func TestRunStaysInRoot(t *testing.T) {
	outside, dir := t.TempDir(), t.TempDir()
	write := func(name string, f *fstest.MapFile) {
		t.Helper()
		if err := os.WriteFile(name, f.Data, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(outside, "liba.so"), file(""))
	write(filepath.Join(dir, "a"), file("exe liba.so libb.so libc.so"))
	lib := filepath.Join(dir, "lib")
	if err := os.Mkdir(lib, 0o755); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(lib, "libc.so.6"), file(""))
	relative, err := filepath.Rel(lib, filepath.Join(outside, "liba.so"))
	if err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"liba.so": filepath.Join(outside, "liba.so"),
		"libb.so": relative,
		"libc.so": "/lib/libc.so.6",
	} {
		if err := os.Symlink(target, filepath.Join(lib, name)); err != nil {
			t.Fatal(err)
		}
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	r, err := Run(root.FS(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := summary(r), []string{"fail /a liba.so /a", "fail /a libb.so /a"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestRunGroups(t *testing.T) {
	r, err := Run(fstest.MapFS{
		"bin/a":      file("exe", `[{"soname":["libx.so"],"priority":"suggested","feature":"a"}]`),
		"bin/b":      file("exe", `[{"soname":["libx.so"],"feature":"b"}]`),
		"bin/c":      file("exe liby.so"),
		"bin/d":      file("exe", `[{"soname":["liby.so"]}]`),
		"lib/z/p.so": file("libx.so liby.so"),
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := []Finding{
		{Soname: []string{"liby.so"}, Files: []File{
			{Path: "/bin/c", Executables: []string{"/bin/c"}},
			{Path: "/bin/d", Warning: true, Priority: "recommended", Executables: []string{"/bin/d"}},
			{Path: "/lib/z/p.so", Warning: true},
		}},
		{Soname: []string{"libx.so"}, Warning: true, Files: []File{
			{Path: "/bin/b", Warning: true, Feature: "b", Priority: "recommended", Executables: []string{"/bin/b"}},
			{Path: "/bin/a", Warning: true, Feature: "a", Priority: "suggested", Executables: []string{"/bin/a"}},
			{Path: "/lib/z/p.so", Warning: true},
		}},
	}
	if !reflect.DeepEqual(r.Findings, want) {
		t.Errorf("got  %+v\nwant %+v", r.Findings, want)
	}
}

func TestErrorPath(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read every directory")
	}
	dir := t.TempDir()
	locked := filepath.Join(dir, "a", "locked")
	if err := os.MkdirAll(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0o755)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	r, err := Run(root.FS(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Errors) != 1 || r.Errors[0].Error() != "/a/locked: permission denied" {
		t.Errorf("got %q", r.Errors)
	}
}

func TestRunOptions(t *testing.T) {
	fsys := fstest.MapFS{
		"bin/a":          file("exe libgpu.so.1", `[{"soname":["libx.so.2","libx.so.1"],"priority":"required"}]`),
		"opt/pkg/b":      file("exe libb.so"),
		"opt/pkg/c.so":   file("libc.so"),
		"opt/pkgs/d":     file("exe libd.so"),
		"link":           link("/opt/pkg"),
		"etc/ld.so.conf": text("/opt/pkg"),
	}
	all := []string{
		"fail /opt/pkg/b libb.so /opt/pkg/b", "fail /opt/pkgs/d libd.so /opt/pkgs/d", "fail /bin/a libgpu.so.1 /bin/a",
		"fail /bin/a libx.so.2|libx.so.1 /bin/a", "warn /opt/pkg/c.so libc.so ",
	}
	tests := []struct {
		name string
		opts Options
		want []string
	}{
		{"none", Options{}, all},
		{"skip", Options{Skip: []string{"/opt/pkg"}}, all[1:4]},
		{"skip without a slash", Options{Skip: []string{"opt/pkg/"}}, all[1:4]},
		{"skip through a symlink", Options{Skip: []string{"/link"}}, all[1:4]},
		{"skip twice", Options{Skip: []string{"/opt", "/opt/pkg"}}, all[2:4]},
		{"provided", Options{Provided: []string{"libgpu.so.1", "libb.so"}}, []string{all[1], all[3], all[4]}},
		{"one alternative is provided", Options{Provided: []string{"libx.so.1"}}, []string{all[0], all[1], all[2], all[4]}},
		{"provided pattern", Options{Provided: []string{"lib[a-z]*"}}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := Run(fsys, tt.opts)
			if err != nil {
				t.Fatal(err)
			}
			if got := summary(r); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}

	// A skipped library does not provide anything.
	skipped := fstest.MapFS{"bin/a": file("exe liba.so"), "usr/lib/liba.so": file("")}
	r, err := Run(skipped, Options{Skip: []string{"/usr/lib"}})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := summary(r), []string{"fail /bin/a liba.so /bin/a"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}

	for _, opts := range []Options{{Skip: []string{"/missing"}}, {Provided: []string{"lib["}}, {Skip: []string{"/"}}} {
		if r, err := Run(fsys, opts); err == nil {
			t.Errorf("%+v: got %+v, want an error", opts, r)
		}
	}
}
