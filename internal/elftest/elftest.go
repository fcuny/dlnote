// Package elftest builds small ELF files for tests.
package elftest

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"slices"
)

// File describes an ELF file that holds only dynamic linking data and the
// given chunks.
type File struct {
	Class   elf.Class        // default ELFCLASS64
	Order   binary.ByteOrder // default little endian
	Machine elf.Machine      // default EM_X86_64
	Type    elf.Type         // default ET_DYN
	Interp  string           // adds PT_INTERP
	Dynamic *Dynamic         // adds a dynamic section and PT_DYNAMIC
	Chunks  []Chunk          // with a Dynamic, each one needs a section

	NoSectionHeaders bool
}

// Dynamic is the content of the dynamic section.
type Dynamic struct {
	Needed                 []string
	Soname, Rpath, Runpath string
	PIE                    bool // sets DF_1_PIE
}

// Chunk is a piece of data with a section header and a program header.
type Chunk struct {
	Data      []byte
	Align     uint64          // default 4
	Section   string          // section name; empty for no section header
	Type      elf.SectionType // default SHT_NOTE
	Flags     elf.SectionFlag
	NoSegment bool   // leave out the PT_NOTE header
	Size      uint64 // size to claim in both headers, if not len(Data)

	segment elf.ProgType // default PT_NOTE
	link    uint32
}

// Note returns one note, padded to 4 bytes. The name gets a trailing NUL.
func Note(order binary.ByteOrder, name string, typ uint32, desc string) []byte {
	b := make([]byte, 12)
	order.PutUint32(b, uint32(len(name)+1))
	order.PutUint32(b[4:], uint32(len(desc)))
	order.PutUint32(b[8:], typ)
	b = pad(append(b, name+"\x00"...), 4)
	return pad(append(b, desc...), 4)
}

func pad(b []byte, align uint64) []byte {
	for uint64(len(b))%align != 0 {
		b = append(b, 0)
	}
	return b
}

// Bytes returns the file. Chunks start right after the ELF header, in order,
// and the header tables come last.
func (f File) Bytes() []byte {
	if f.Class == elf.ELFCLASSNONE {
		f.Class = elf.ELFCLASS64
	}
	if f.Order == nil {
		f.Order = binary.LittleEndian
	}
	if f.Type == elf.ET_NONE {
		f.Type = elf.ET_DYN
	}
	if f.Machine == elf.EM_NONE {
		f.Machine = elf.EM_X86_64
	}
	chunks := slices.Clone(f.Chunks)
	if f.Interp != "" {
		chunks = append(chunks, Chunk{Section: ".interp", Type: elf.SHT_PROGBITS, segment: elf.PT_INTERP, Data: []byte(f.Interp + "\x00")})
	}
	if f.Dynamic != nil {
		dynamic, dynstr := f.Dynamic.encode(f.Class, f.Order)
		chunks = append(chunks,
			Chunk{Section: ".dynstr", Type: elf.SHT_STRTAB, NoSegment: true, Data: dynstr},
			// Section 0 is empty, so .dynstr has index len(chunks)+1.
			Chunk{Section: ".dynamic", Type: elf.SHT_DYNAMIC, segment: elf.PT_DYNAMIC, Align: 8, Data: dynamic, link: uint32(len(chunks) + 1)},
		)
	}

	ehsize, phsize, shsize := binary.Size(elf.Header64{}), binary.Size(elf.Prog64{}), binary.Size(elf.Section64{})
	if f.Class == elf.ELFCLASS32 {
		ehsize, phsize, shsize = binary.Size(elf.Header32{}), binary.Size(elf.Prog32{}), binary.Size(elf.Section32{})
	}

	body := make([]byte, ehsize)
	names := []byte{0}
	addName := func(s string) uint32 {
		off := len(names)
		names = append(names, s+"\x00"...)
		return uint32(off)
	}
	var progs []elf.Prog64
	sections := []elf.Section64{{}}
	for _, c := range chunks {
		if c.Align == 0 {
			c.Align = 4
		}
		if c.Type == elf.SHT_NULL {
			c.Type = elf.SHT_NOTE
		}
		if c.segment == elf.PT_NULL {
			c.segment = elf.PT_NOTE
		}
		if c.Size == 0 {
			c.Size = uint64(len(c.Data))
		}
		body = pad(body, c.Align)
		off := uint64(len(body))
		body = append(body, c.Data...)
		if c.Section != "" {
			sections = append(sections, elf.Section64{
				Name: addName(c.Section), Type: uint32(c.Type), Flags: uint64(c.Flags),
				Off: off, Size: c.Size, Link: c.link, Addralign: c.Align,
			})
		}
		if !c.NoSegment {
			progs = append(progs, elf.Prog64{
				Type: uint32(c.segment), Flags: uint32(elf.PF_R),
				Off: off, Filesz: c.Size, Memsz: c.Size, Align: c.Align,
			})
		}
	}
	shstrtab := elf.Section64{Name: addName(".shstrtab"), Type: uint32(elf.SHT_STRTAB), Addralign: 1}
	shstrtab.Off, shstrtab.Size = uint64(len(body)), uint64(len(names))
	sections = append(sections, shstrtab)
	body = pad(append(body, names...), 8)

	var tables bytes.Buffer
	put := func(v any) {
		if err := binary.Write(&tables, f.Order, v); err != nil {
			panic(err)
		}
	}
	for _, p := range progs {
		if f.Class == elf.ELFCLASS64 {
			put(p)
			continue
		}
		put(elf.Prog32{
			Type: p.Type, Flags: p.Flags, Off: uint32(p.Off),
			Filesz: uint32(p.Filesz), Memsz: uint32(p.Memsz), Align: uint32(p.Align),
		})
	}
	for _, s := range sections {
		if f.Class == elf.ELFCLASS64 {
			put(s)
			continue
		}
		put(elf.Section32{
			Name: s.Name, Type: s.Type, Flags: uint32(s.Flags),
			Off: uint32(s.Off), Size: uint32(s.Size), Link: s.Link, Addralign: uint32(s.Addralign),
		})
	}

	h := elf.Header64{
		Type: uint16(f.Type), Machine: uint16(f.Machine), Version: uint32(elf.EV_CURRENT),
		Phoff: uint64(len(body)), Shoff: uint64(len(body) + len(progs)*phsize),
		Ehsize: uint16(ehsize), Phentsize: uint16(phsize), Phnum: uint16(len(progs)),
		Shentsize: uint16(shsize), Shnum: uint16(len(sections)), Shstrndx: uint16(len(sections) - 1),
	}
	if f.NoSectionHeaders {
		h.Shoff, h.Shnum, h.Shstrndx = 0, 0, 0
	}
	copy(h.Ident[:], elf.ELFMAG)
	h.Ident[elf.EI_CLASS] = byte(f.Class)
	h.Ident[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	h.Ident[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	if f.Order == binary.BigEndian {
		h.Ident[elf.EI_DATA] = byte(elf.ELFDATA2MSB)
	}
	var header bytes.Buffer
	var v any = h
	if f.Class == elf.ELFCLASS32 {
		v = elf.Header32{
			Ident: h.Ident, Type: h.Type, Machine: h.Machine, Version: h.Version,
			Phoff: uint32(h.Phoff), Shoff: uint32(h.Shoff),
			Ehsize: h.Ehsize, Phentsize: h.Phentsize, Phnum: h.Phnum,
			Shentsize: h.Shentsize, Shnum: h.Shnum, Shstrndx: h.Shstrndx,
		}
	}
	if err := binary.Write(&header, f.Order, v); err != nil {
		panic(err)
	}
	copy(body, header.Bytes())
	return append(body, tables.Bytes()...)
}

func (d Dynamic) encode(class elf.Class, order binary.ByteOrder) (dynamic, dynstr []byte) {
	dynstr = []byte{0}
	put := func(tag elf.DynTag, val uint64) {
		b := make([]byte, 16)
		if class == elf.ELFCLASS32 {
			b = b[:8]
			order.PutUint32(b, uint32(tag))
			order.PutUint32(b[4:], uint32(val))
		} else {
			order.PutUint64(b, uint64(tag))
			order.PutUint64(b[8:], val)
		}
		dynamic = append(dynamic, b...)
	}
	putString := func(tag elf.DynTag, s string) {
		if s != "" {
			put(tag, uint64(len(dynstr)))
			dynstr = append(dynstr, s+"\x00"...)
		}
	}
	for _, n := range d.Needed {
		putString(elf.DT_NEEDED, n)
	}
	putString(elf.DT_SONAME, d.Soname)
	putString(elf.DT_RPATH, d.Rpath)
	putString(elf.DT_RUNPATH, d.Runpath)
	if d.PIE {
		put(elf.DT_FLAGS_1, uint64(elf.DF_1_PIE))
	}
	put(elf.DT_NULL, 0)
	return dynamic, dynstr
}
