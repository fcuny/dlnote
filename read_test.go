package dlnote

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"reflect"
	"slices"
	"strings"
	"testing"

	"fcuny.net/dlnote/internal/elftest"
)

const (
	fooJSON = `[{"soname":["libfoo.so.1","libfoo.so.0"],"feature":"foo","description":"Enables foo","priority":"suggested"}]`
	barJSON = `[{"soname":["libbar.so.2"]},{"soname":["libbaz.so.3"],"priority":"required"}]`
)

var (
	fooDeps = []Dep{{[]string{"libfoo.so.1", "libfoo.so.0"}, "foo", "Enables foo", Suggested}}
	barDeps = []Dep{
		{Soname: []string{"libbar.so.2"}, Priority: Recommended},
		{Soname: []string{"libbaz.so.3"}, Priority: Required},
	}
)

func le(desc string) []byte {
	return elftest.Note(binary.LittleEndian, "FDO", noteType, desc+"\x00")
}

func read(t *testing.T, f elftest.File) (*Metadata, error) {
	t.Helper()
	ef, err := elf.NewFile(bytes.NewReader(f.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	return Read(ef)
}

func TestReadFormats(t *testing.T) {
	for _, class := range []elf.Class{elf.ELFCLASS32, elf.ELFCLASS64} {
		for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			t.Run(class.String()+" "+order.String(), func(t *testing.T) {
				m, err := read(t, elftest.File{Class: class, Order: order, Chunks: []elftest.Chunk{
					{Section: ".note.gnu.build-id", Data: elftest.Note(order, "GNU", 3, "12345678901234567890")},
					{Section: sectionName, Data: slices.Concat(
						elftest.Note(order, "FDO", noteType, fooJSON+"\x00"),
						elftest.Note(order, "FDO", noteType, barJSON+"\x00"),
					)},
				}})
				if err != nil {
					t.Fatal(err)
				}
				want := &Metadata{Notes: 2, Deps: slices.Concat(fooDeps, barDeps)}
				if !reflect.DeepEqual(m, want) {
					t.Errorf("got  %+v\nwant %+v", m, want)
				}
			})
		}
	}
}

func TestRead(t *testing.T) {
	buildID := elftest.Chunk{Section: ".note.gnu.build-id", Data: elftest.Note(binary.LittleEndian, "GNU", 3, "1234")}
	tests := []struct {
		name string
		file elftest.File
		want Metadata
	}{
		{
			name: "no note",
			file: elftest.File{Chunks: []elftest.Chunk{buildID}},
		},
		{
			name: "no section or segment",
			file: elftest.File{},
		},
		{
			name: "a note without dependencies",
			file: elftest.File{Chunks: []elftest.Chunk{{Section: sectionName, Data: le(`[]`)}}},
			want: Metadata{Notes: 1},
		},
		{
			name: "unknown keys",
			file: elftest.File{Chunks: []elftest.Chunk{{Section: sectionName, Data: le(`[{"soname":["a"],"SONAME":1,"new":{"x":[]}}]`)}}},
			want: Metadata{Notes: 1, Deps: []Dep{{Soname: []string{"a"}, Priority: Recommended}}},
		},
		{
			name: "section only",
			file: elftest.File{Chunks: []elftest.Chunk{{Section: sectionName, NoSegment: true, Data: le(fooJSON)}}},
			want: Metadata{Notes: 1, Deps: fooDeps, Warnings: []Warning{NoSegment}},
		},
		{
			name: "segment only",
			file: elftest.File{Chunks: []elftest.Chunk{{Data: le(fooJSON)}}},
			want: Metadata{Notes: 1, Deps: fooDeps, Warnings: []Warning{NoSection}},
		},
		{
			name: "section with another name",
			file: elftest.File{Chunks: []elftest.Chunk{{Section: ".notes", Data: le(fooJSON)}}},
			want: Metadata{Notes: 1, Deps: fooDeps, Warnings: []Warning{NoSection}},
		},
		{
			name: "named section that is not SHT_NOTE",
			file: elftest.File{Chunks: []elftest.Chunk{{Section: sectionName, Type: elf.SHT_PROGBITS, Data: le(fooJSON)}}},
			want: Metadata{Notes: 1, Deps: fooDeps},
		},
		{
			name: "relocatable object",
			file: elftest.File{Type: elf.ET_REL, Chunks: []elftest.Chunk{{Section: sectionName, NoSegment: true, Data: le(fooJSON)}}},
			want: Metadata{Notes: 1, Deps: fooDeps},
		},
		{
			name: "a warning appears once",
			file: elftest.File{Chunks: []elftest.Chunk{{Section: sectionName, NoSegment: true, Data: slices.Concat(le(fooJSON), le(barJSON))}}},
			want: Metadata{Notes: 2, Deps: slices.Concat(fooDeps, barDeps), Warnings: []Warning{NoSegment}},
		},
		{
			name: "another owner",
			file: elftest.File{Chunks: []elftest.Chunk{{Section: sectionName, Data: elftest.Note(binary.LittleEndian, "Go", noteType, fooJSON+"\x00")}}},
			want: Metadata{Notes: 1, Deps: fooDeps, Warnings: []Warning{WrongOwner}},
		},
		{
			name: "no NUL after the JSON",
			file: elftest.File{Chunks: []elftest.Chunk{{Section: sectionName, Data: elftest.Note(binary.LittleEndian, "FDO", noteType, fooJSON)}}},
			want: Metadata{Notes: 1, Deps: fooDeps, Warnings: []Warning{Unterminated}},
		},
		{
			name: "the FDO owner with another type",
			file: elftest.File{Chunks: []elftest.Chunk{{Section: ".note.package", Data: elftest.Note(binary.LittleEndian, "FDO", 0xcafe1a7e, "{}\x00")}}},
		},
		{
			// The description ends at offset 20, so the second note starts at
			// 24 with an alignment of 8, and at 20 with an alignment of 4.
			name: "8-byte alignment",
			file: elftest.File{Chunks: []elftest.Chunk{{Section: ".note.x", Align: 8, Data: slices.Concat(
				elftest.Note(binary.LittleEndian, "GNU", 5, "1234"), make([]byte, 4),
				elftest.Note(binary.LittleEndian, "GNU", 5, "12345678"),
			)}}},
		},
		{
			name: "padding after the last note",
			file: elftest.File{Chunks: []elftest.Chunk{{Section: sectionName, Data: append(le(fooJSON), 0, 0, 0, 0)}}},
			want: Metadata{Notes: 1, Deps: fooDeps},
		},
		{
			name: "NOBITS section of a debug file",
			file: elftest.File{Chunks: []elftest.Chunk{{Section: sectionName, Type: elf.SHT_NOBITS, NoSegment: true, Size: 64}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := read(t, tt.file)
			if err != nil {
				t.Fatal(err)
			}
			if len(m.Deps) == 0 {
				m.Deps = nil
			}
			if !reflect.DeepEqual(*m, tt.want) {
				t.Errorf("got  %+v\nwant %+v", *m, tt.want)
			}
		})
	}
}

func TestReadRejects(t *testing.T) {
	section := func(b []byte) elftest.Chunk { return elftest.Chunk{Section: sectionName, Data: b} }
	good := le(fooJSON)
	tests := []struct {
		name  string
		chunk elftest.Chunk
		want  string
	}{
		{"truncated header", section(good[:8]), "truncated note header"},
		{"truncated name", section(good[:14]), "truncated note name"},
		{"truncated description", section(good[:40]), "truncated note description"},
		{"huge name", section(slices.Concat([]byte{0xff, 0xff, 0xff, 0xff}, good[4:])), "truncated note name"},
		{"huge description", section(slices.Concat(good[:4], []byte{0xff, 0xff, 0xff, 0xff}, good[8:])), "truncated note description"},
		{"section past the end of the file", elftest.Chunk{Section: sectionName, Data: good, Size: 1 << 20}, "truncated: "},
		{"section over the size limit", elftest.Chunk{Section: sectionName, Data: good, Size: maxNoteBytes + 1}, "more than the limit"},
		{"compressed section", elftest.Chunk{Section: sectionName, NoSegment: true, Flags: elf.SHF_COMPRESSED, Data: make([]byte, 24)}, ""},
		{"empty description", section(le("")), "dlopen note at offset 0x40"},
		{"not JSON", section(le("libfoo.so.1")), "invalid character"},
		{"data after the JSON", section(le("[]\x00[]")), "after top-level value"},
		{"null", section(le("null")), "not an array"},
		{"object", section(le(`{"soname":["a"]}`)), "dlopen note"},
		{"null entry", section(le(`[null]`)), "soname list is missing"},
		{"no soname", section(le(`[{"feature":"a"}]`)), "soname list is missing"},
		{"soname in the wrong case", section(le(`[{"SONAME":["a"]}]`)), "soname list is missing"},
		{"soname is a string", section(le(`[{"soname":"a"}]`)), "dlopen note"},
		{"empty soname list", section(le(`[{"soname":[]}]`)), "soname list is missing"},
		{"null soname", section(le(`[{"soname":["a",null]}]`)), "empty string"},
		{"duplicate key", section(le(`[{"soname":["a"],"soname":["b"]}]`)), "duplicate"},
		{"duplicate priority", section(le(`[{"soname":["a"],"priority":"required","priority":"suggested"}]`)), "duplicate"},
		{"unknown priority", section(le(`[{"soname":["a"],"priority":"optional"}]`)), "unknown priority"},
		{"empty priority", section(le(`[{"soname":["a"],"priority":""}]`)), "priority is an empty string"},
		{"escaped control character", section(le(`[{"soname":["a\u001b"]}]`)), "control character"},
		{"invalid UTF-8", section(le("[{\"soname\":[\"a\xff\"]}]")), "invalid UTF-8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ef, err := elf.NewFile(bytes.NewReader(elftest.File{Chunks: []elftest.Chunk{tt.chunk}}.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			m, err := Read(ef)
			if err == nil {
				t.Fatalf("got %+v, want an error", m)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not contain %q", err, tt.want)
			}
		})
	}
}

// FuzzRead checks that Read never panics on malformed notes, and that Encode
// accepts whatever Read returns.
func FuzzRead(f *testing.F) {
	f.Add(le(fooJSON), false, false, uint8(4))
	f.Add(slices.Concat(le(fooJSON), le(barJSON)), true, false, uint8(4))
	f.Add(elftest.Note(binary.BigEndian, "FDO", noteType, barJSON+"\x00"), false, true, uint8(8))
	f.Fuzz(func(t *testing.T, data []byte, class32, bigEndian bool, align uint8) {
		file := elftest.File{Chunks: []elftest.Chunk{{Section: sectionName, Data: data, Align: uint64(align)}}}
		if class32 {
			file.Class = elf.ELFCLASS32
		}
		if bigEndian {
			file.Order = binary.BigEndian
		}
		ef, err := elf.NewFile(bytes.NewReader(file.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		m, err := Read(ef)
		if err != nil {
			return
		}
		if m.Notes == 0 && len(m.Deps) > 0 {
			t.Errorf("%d dependencies without a note", len(m.Deps))
		}
		if _, err := Encode(m.Deps); err != nil {
			t.Errorf("Encode rejects the result of Read: %v", err)
		}
	})
}
