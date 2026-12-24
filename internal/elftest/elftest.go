// Package elftest builds small ELF files for tests.
package elftest

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
)

// File describes an ELF file that holds only the given chunks.
type File struct {
	Class  elf.Class        // default ELFCLASS64
	Order  binary.ByteOrder // default little endian
	Type   elf.Type         // default ET_DYN
	Chunks []Chunk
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
	for _, c := range f.Chunks {
		if c.Align == 0 {
			c.Align = 4
		}
		if c.Type == elf.SHT_NULL {
			c.Type = elf.SHT_NOTE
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
				Off: off, Size: c.Size, Addralign: c.Align,
			})
		}
		if !c.NoSegment {
			progs = append(progs, elf.Prog64{
				Type: uint32(elf.PT_NOTE), Flags: uint32(elf.PF_R),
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
			Off: uint32(s.Off), Size: uint32(s.Size), Addralign: uint32(s.Addralign),
		})
	}

	h := elf.Header64{
		Type: uint16(f.Type), Machine: uint16(elf.EM_X86_64), Version: uint32(elf.EV_CURRENT),
		Phoff: uint64(len(body)), Shoff: uint64(len(body) + len(progs)*phsize),
		Ehsize: uint16(ehsize), Phentsize: uint16(phsize), Phnum: uint16(len(progs)),
		Shentsize: uint16(shsize), Shnum: uint16(len(sections)), Shstrndx: uint16(len(sections) - 1),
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
