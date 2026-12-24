package check

import (
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"

	"fcuny.net/dlnote"
)

// object is an ELF executable or shared library.
type object struct {
	path       string // without symlinks, relative to the root
	abi        abi
	executable bool
	soname     string
	needed     []string
	rpath      []string // not expanded
	runpath    []string // not expanded
	deps       []dlnote.Dep
}

// abi is what a library must share with a binary for the loader to accept it.
type abi struct {
	class   elf.Class
	data    elf.Data
	machine elf.Machine
}

// readObject returns nil if the file is not an ELF executable or library.
//
// It turns a panic into an error, because debug/elf is not hardened against
// malformed files.
func readObject(fsys fs.FS, name string) (o *object, err error) {
	defer func() {
		if r := recover(); r != nil {
			o, err = nil, fmt.Errorf("malformed ELF file: %v", r)
		}
	}()

	file, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	r, ok := file.(io.ReaderAt)
	if !ok {
		return nil, errors.New("the file system does not support random access")
	}
	magic := make([]byte, len(elf.ELFMAG))
	if n, err := r.ReadAt(magic, 0); n < len(magic) {
		if err == io.EOF {
			err = nil // too short for an ELF file
		}
		return nil, err
	}
	if string(magic) != elf.ELFMAG {
		return nil, nil
	}

	f, err := elf.NewFile(r)
	if err != nil {
		return nil, err
	}
	if f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN {
		return nil, nil
	}
	o = &object{path: name, abi: abi{f.Class, f.Data, f.Machine}}

	var interp, dynamic bool
	for _, p := range f.Progs {
		interp = interp || p.Type == elf.PT_INTERP
		dynamic = dynamic || p.Type == elf.PT_DYNAMIC
	}
	if dynamic && len(f.Sections) == 0 {
		// debug/elf would report a file without dependencies.
		return nil, errors.New("no section headers, so its dependencies are unknown")
	}

	dynString := func(tag elf.DynTag) []string {
		s, tagErr := f.DynString(tag)
		if err == nil && tagErr != nil {
			err = fmt.Errorf("%v: %w", tag, tagErr)
		}
		return s
	}
	o.needed = dynString(elf.DT_NEEDED)
	if s := dynString(elf.DT_SONAME); len(s) > 0 {
		o.soname = s[0]
	}
	o.rpath = splitPath(dynString(elf.DT_RPATH))
	o.runpath = splitPath(dynString(elf.DT_RUNPATH))
	if err != nil {
		return nil, err
	}

	flags, err := f.DynValue(elf.DT_FLAGS_1)
	if err != nil {
		return nil, err
	}
	pie := len(flags) > 0 && elf.DynFlag1(flags[0])&elf.DF_1_PIE != 0
	// Some libraries, such as libc, have an interpreter so that users can run
	// them. Their soname tells them apart from old position-independent
	// executables without DF_1_PIE.
	o.executable = f.Type == elf.ET_EXEC || pie || interp && o.soname == ""

	m, err := dlnote.Read(f)
	if err != nil {
		return nil, err
	}
	o.deps = m.Deps
	return o, nil
}

func splitPath(paths []string) []string {
	var dirs []string
	for _, p := range paths {
		for dir := range strings.SplitSeq(p, ":") {
			if dir != "" {
				dirs = append(dirs, dir)
			}
		}
	}
	return dirs
}
