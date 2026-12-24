package dlnote

import (
	"bytes"
	"cmp"
	"debug/elf"
	"encoding/binary"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"slices"
)

const (
	noteType    = 0x407c0c0a
	noteOwner   = "FDO"
	sectionName = ".note.dlopen"

	// maxNoteBytes limits how much of a file Read loads for one section or
	// segment, so that a malformed header can't exhaust memory.
	maxNoteBytes = 16 << 20
)

// Metadata is what the dlopen notes of an ELF file say.
type Metadata struct {
	// Deps lists the entries of all notes, in file order.
	Deps []Dep
	// Notes is the number of dlopen notes. It is 0 if the file has none. A
	// file can have a note that lists no dependencies.
	Notes int
	// Warnings lists the reasons why some tools ignore or misread a note that
	// Read accepts. Each reason appears at most once.
	Warnings []Warning
}

// Warning is a reason why tools disagree about a note.
type Warning string

const (
	// NoSegment does not apply to relocatable objects, which have no program
	// headers.
	NoSegment    Warning = "no PT_NOTE program header covers the note, so systemd-analyze ignores it"
	NoSection    Warning = "the note is not in a section named .note.dlopen, so dlopen-notes and dracut ignore it"
	WrongOwner   Warning = "the note owner is not FDO, so dlopen-notes ignores it"
	Unterminated Warning = "the note has no NUL after the JSON, so dracut can read past its end"
)

// Read returns the content of all dlopen notes in f.
//
// Read identifies notes by type. It looks in note sections and in PT_NOTE
// segments, and counts a note that is in both once. A file without a dlopen
// note is not an error: Metadata.Notes is 0.
//
// Read returns an error if a note is malformed or if an entry breaks the rules
// of the specification. It ignores unknown JSON keys.
func Read(f *elf.File) (*Metadata, error) {
	type found struct {
		note
		inSegment, inSection bool
	}
	notes := map[uint64]*found{} // by file offset
	scan := func(r io.ReaderAt, offset, size, align uint64, mark func(*found)) error {
		if size > maxNoteBytes {
			return fmt.Errorf("%d bytes of notes, more than the limit of %d", size, maxNoteBytes)
		}
		b := make([]byte, size)
		if n, err := r.ReadAt(b, 0); uint64(n) < size {
			return fmt.Errorf("truncated: %w", err)
		}
		ns, err := parseNotes(b, f.ByteOrder, align)
		for _, n := range ns {
			n.offset += offset
			if notes[n.offset] == nil {
				notes[n.offset] = &found{note: n}
			}
			mark(notes[n.offset])
		}
		return err
	}

	for i, p := range f.Progs {
		if p.Type != elf.PT_NOTE {
			continue
		}
		if err := scan(p, p.Off, p.Filesz, p.Align, func(n *found) { n.inSegment = true }); err != nil {
			return nil, fmt.Errorf("program header %d: %w", i, err)
		}
	}
	for _, s := range f.Sections {
		if s.Type == elf.SHT_NOBITS || s.Type != elf.SHT_NOTE && s.Name != sectionName {
			continue
		}
		if s.Flags&elf.SHF_COMPRESSED != 0 {
			return nil, fmt.Errorf("section %q: compressed notes are not supported", s.Name)
		}
		named := s.Name == sectionName
		if err := scan(s, s.Offset, s.FileSize, s.Addralign, func(n *found) { n.inSection = n.inSection || named }); err != nil {
			return nil, fmt.Errorf("section %q: %w", s.Name, err)
		}
	}

	sorted := make([]*found, 0, len(notes))
	for _, n := range notes {
		sorted = append(sorted, n)
	}
	slices.SortFunc(sorted, func(a, b *found) int { return cmp.Compare(a.offset, b.offset) })

	m := &Metadata{Notes: len(notes)}
	warn := func(bad bool, w Warning) {
		if bad && !slices.Contains(m.Warnings, w) {
			m.Warnings = append(m.Warnings, w)
		}
	}
	for _, n := range sorted {
		deps, err := decode(n.desc)
		if err != nil {
			return nil, fmt.Errorf("dlopen note at offset %#x: %w", n.offset, err)
		}
		m.Deps = append(m.Deps, deps...)
		warn(!n.inSegment && f.Type != elf.ET_REL, NoSegment)
		warn(!n.inSection, NoSection)
		warn(n.owner != noteOwner, WrongOwner)
		warn(!bytes.HasSuffix(n.desc, []byte{0}), Unterminated)
	}
	return m, nil
}

type note struct {
	offset uint64
	owner  string
	desc   []byte
}

// parseNotes returns the dlopen notes in b, which holds a sequence of notes of
// any type. Offsets are relative to b.
func parseNotes(b []byte, order binary.ByteOrder, align uint64) ([]note, error) {
	// The gABI aligns the notes of some 64-bit files to 8 bytes. Everything
	// else uses 4, whatever the header says.
	if align != 8 {
		align = 4
	}
	const headerSize = 12
	size := uint64(len(b))
	alignUp := func(n uint64) uint64 { return (n + align - 1) &^ (align - 1) }

	var notes []note
	for off := uint64(0); off < size; {
		if size-off < headerSize {
			if len(bytes.Trim(b[off:], "\x00")) == 0 {
				break // padding
			}
			return nil, fmt.Errorf("truncated note header at offset %#x", off)
		}
		namesz := uint64(order.Uint32(b[off:]))
		descsz := uint64(order.Uint32(b[off+4:]))
		typ := order.Uint32(b[off+8:])

		// None of these sums can overflow: size is at most maxNoteBytes and
		// the lengths have 32 bits.
		name := off + headerSize
		if name+namesz > size {
			return nil, fmt.Errorf("truncated note name at offset %#x", off)
		}
		desc := min(alignUp(name+namesz), size) // a last note without a description may lack padding
		if desc+descsz > size {
			return nil, fmt.Errorf("truncated note description at offset %#x", off)
		}
		if typ == noteType {
			notes = append(notes, note{
				offset: off,
				owner:  string(bytes.TrimSuffix(b[name:name+namesz], []byte{0})),
				desc:   b[desc : desc+descsz],
			})
		}
		off = alignUp(desc + descsz)
	}
	return notes, nil
}

// decode parses the description of one dlopen note.
func decode(desc []byte) ([]Dep, error) {
	desc = bytes.TrimRight(desc, "\x00")
	// Priority shadows the field in Dep, to tell an absent priority from an
	// empty one.
	var entries []struct {
		Dep
		Priority *Priority `json:"priority"`
	}
	if err := json.Unmarshal(desc, &entries); err != nil {
		return nil, err
	}
	if entries == nil {
		return nil, errors.New("JSON is null, not an array")
	}
	deps := make([]Dep, len(entries))
	for i, e := range entries {
		d := e.Dep
		d.Priority = Recommended
		if e.Priority != nil {
			d.Priority = *e.Priority
		}
		if d.Priority == "" {
			return nil, fmt.Errorf("dependency %d: priority is an empty string", i)
		}
		if err := d.validate(); err != nil {
			return nil, fmt.Errorf("dependency %d: %w", i, err)
		}
		deps[i] = d
	}
	return deps, nil
}
