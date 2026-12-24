// Package check finds the libraries that the binaries of a root filesystem
// need and that the root filesystem does not provide.
package check

import (
	"cmp"
	"debug/elf"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"

	"fcuny.net/dlnote"
)

// Report is the result of Run.
type Report struct {
	Executables int       `json:"executables"`
	Libraries   int       `json:"libraries"`
	Findings    []Finding `json:"findings"` // failures first
	// Errors lists files that Run could not check.
	Errors []error `json:"-"`
}

// Finding is a missing library.
type Finding struct {
	// Soname lists the alternatives. All of them are missing.
	Soname []string `json:"soname"`
	// Warning is false if an executable is broken without the library.
	Warning bool `json:"warning"`
	// Files need the library. Those that matter most come first.
	Files []File `json:"files"`
}

// File is an executable or library that needs a missing library.
type File struct {
	Path string `json:"path"` // absolute, inside the root
	// Warning is false if an executable is broken without the library.
	Warning bool `json:"warning"`
	// Feature and Priority come from the dlopen note. Priority is empty for a
	// DT_NEEDED entry.
	Feature  string          `json:"feature,omitzero"`
	Priority dlnote.Priority `json:"priority,omitzero"`
	// Executables lists the executables that load the file, including the file
	// if it is one. It is empty if Run found none.
	Executables []string `json:"executables"`
}

// compare sorts the files that matter most first.
func (f File) compare(other File) int {
	rank := func(f File) int {
		n := slices.Index([]dlnote.Priority{"", dlnote.Required, dlnote.Recommended, dlnote.Suggested}, f.Priority)
		if len(f.Executables) == 0 {
			n += 10
		}
		if f.Warning {
			n += 100
		}
		return n
	}
	return cmp.Or(
		cmp.Compare(rank(f), rank(other)),
		cmp.Compare(f.Path, other.Path),
		cmp.Compare(f.Feature, other.Feature),
	)
}

// Options changes what Run checks.
type Options struct {
	// Skip lists directories inside the root that Run ignores. It does not
	// check their files, or use them to provide libraries.
	Skip []string
	// Provided has patterns, in the syntax of path.Match, for the sonames of
	// libraries that something outside the root provides.
	Provided []string
}

// Run checks every ELF executable and library in fsys.
//
// It follows each executable the way the dynamic loader does, through its
// DT_NEEDED entries and its dlopen notes. A missing DT_NEEDED library or
// required dependency breaks the executable. If the path to it goes through a
// recommended or suggested dependency, it is only a warning.
//
// Libraries that no executable loads can be plugins, whose dependencies the
// program that loads them may provide. Run checks each one alone, and what
// they miss is a warning.
//
// Run returns an error if it can't check fsys at all.
func Run(fsys fs.FS, opts Options) (*Report, error) {
	for _, pattern := range opts.Provided {
		if _, err := path.Match(pattern, ""); err != nil {
			return nil, fmt.Errorf("pattern %q: %w", pattern, err)
		}
	}
	// These hold no files in an image, and reading them on a running system
	// can block.
	skip := map[string]bool{"dev": true, "proc": true, "sys": true}
	for _, dir := range opts.Skip {
		resolved, err := resolve(fsys, dir)
		if err != nil {
			return nil, fmt.Errorf("skip: %w", fileError(strings.TrimPrefix(dir, "/"), err))
		}
		skip[resolved] = true
	}
	c := &checker{
		fsys:     fsys,
		skip:     skip,
		provided: opts.Provided,
		objects:  map[string]*object{},
		lookups:  map[string]*object{},
		reached:  map[*object]bool{},
		missing:  map[string]*missing{},
	}
	var err error
	if c.confDirs, err = ldSoConf(fsys, "/etc/ld.so.conf"); err != nil {
		return nil, fmt.Errorf("ld.so.conf: %w", err)
	}
	report := &Report{}
	if report.Errors, err = c.readObjects(); err != nil {
		return nil, err
	}
	if len(c.objects) == 0 && len(report.Errors) == 0 {
		return nil, errors.New("no ELF executable or library found")
	}

	paths := slices.Sorted(maps.Keys(c.objects))
	for _, p := range paths {
		if o := c.objects[p]; o.executable {
			report.Executables++
			c.checkExecutable(o)
		} else {
			report.Libraries++
		}
	}
	for _, p := range paths {
		if o := c.objects[p]; !c.reached[o] {
			c.checkAlone(o)
		}
	}

	report.Findings = c.group()
	return report, nil
}

// group returns one finding for each missing library.
func (c *checker) group() []Finding {
	groups := map[string]*Finding{}
	for _, m := range c.missing {
		key := fmt.Sprintf("%q", m.soname)
		if groups[key] == nil {
			groups[key] = &Finding{Soname: m.soname}
		}
		groups[key].Files = append(groups[key].Files, m.File)
	}
	var findings []Finding
	for _, f := range groups {
		slices.SortFunc(f.Files, File.compare)
		f.Warning = f.Files[0].Warning
		findings = append(findings, *f)
	}
	slices.SortFunc(findings, func(a, b Finding) int {
		if a.Warning != b.Warning {
			if b.Warning {
				return -1
			}
			return 1
		}
		return slices.Compare(a.Soname, b.Soname)
	})
	return findings
}

type checker struct {
	fsys     fs.FS
	skip     map[string]bool // directories, without symlinks
	provided []string
	confDirs []string
	objects  map[string]*object // by path without symlinks
	lookups  map[string]*object // by path before resolving symlinks
	reached  map[*object]bool   // loaded by at least one executable
	missing  map[string]*missing
}

// missing is one dependency of one file.
type missing struct {
	File
	soname []string
}

// readObjects fills c.objects. The returned slice has the files that it could
// not read.
func (c *checker) readObjects() ([]error, error) {
	var errs []error
	err := fs.WalkDir(c.fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			if name == "." {
				return err
			}
			errs = append(errs, fileError(name, err))
			return nil
		}
		if d.IsDir() && c.skip[name] {
			return fs.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		o, err := readObject(c.fsys, name)
		if err != nil {
			errs = append(errs, fileError(name, err))
		} else if o != nil {
			c.objects[name] = o
		}
		return nil
	})
	return errs, err
}

// fileError names the file by its path inside the root. The path in a
// PathError can be relative, or a path of the host.
func fileError(name string, err error) error {
	if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
		err = pathErr.Err
	}
	return fmt.Errorf("/%s: %w", name, err)
}

// mapping is an object that a process has loaded.
type mapping struct {
	*object
	origin  string   // directory of the path that the loader used
	loader  *mapping // nil for the executable
	warning bool     // the executable works without it
}

// process imitates the dynamic loader for one executable.
type process struct {
	c          *checker
	executable *object
	names      map[string]bool // names that the loader takes as loaded
	mappings   []*mapping
}

func (c *checker) checkExecutable(o *object) {
	p := &process{c: c, executable: o, names: map[string]bool{}}
	p.load(&mapping{object: o, origin: "/" + path.Dir(o.path)})
	// Load what the executable can't work without first, so that a library
	// that is needed both ways counts as needed.
	for _, warning := range []bool{false, true} {
		for i := 0; i < len(p.mappings); i++ { // load appends to p.mappings
			m := p.mappings[i]
			for _, d := range m.deps {
				if (m.warning || d.Priority != dlnote.Required) != warning {
					continue
				}
				if next := p.find(m, d.Soname); next != nil {
					next.warning = warning
					p.load(next)
				} else if !p.loaded(d.Soname) {
					c.report(m.object, d, warning, o)
				}
			}
		}
	}
}

// load adds m and, breadth first, everything that it needs through DT_NEEDED.
func (p *process) load(m *mapping) {
	first := len(p.mappings)
	p.add(m)
	for i := first; i < len(p.mappings); i++ {
		m := p.mappings[i]
		for _, name := range m.needed {
			soname := []string{name}
			if next := p.find(m, soname); next != nil {
				next.warning = m.warning
				p.add(next)
			} else if !p.loaded(soname) {
				p.c.report(m.object, dlnote.Dep{Soname: soname}, m.warning, p.executable)
			}
		}
	}
}

func (p *process) add(m *mapping) {
	p.c.reached[m.object] = true
	if m.soname != "" {
		p.names[m.soname] = true
	}
	p.mappings = append(p.mappings, m)
}

func (p *process) loaded(sonames []string) bool {
	return slices.ContainsFunc(sonames, func(s string) bool { return p.names[s] })
}

// find looks for the first available alternative. It returns nil if the
// process has already loaded it, or if all alternatives are missing.
func (p *process) find(m *mapping, sonames []string) *mapping {
	for _, name := range sonames {
		if p.names[name] {
			return nil
		}
		o, origin := p.c.lookup(m, name)
		if o == nil {
			continue
		}
		p.names[name] = true
		if slices.ContainsFunc(p.mappings, func(m *mapping) bool { return m.object == o }) {
			return nil // loaded under another name
		}
		return &mapping{object: o, origin: origin, loader: m}
	}
	return nil
}

// checkAlone checks the direct dependencies of a library that no executable
// loads.
func (c *checker) checkAlone(o *object) {
	m := &mapping{object: o, origin: "/" + path.Dir(o.path)}
	check := func(d dlnote.Dep) {
		for _, name := range d.Soname {
			if found, _ := c.lookup(m, name); found != nil {
				return
			}
		}
		c.report(o, d, true, nil)
	}
	for _, name := range o.needed {
		check(dlnote.Dep{Soname: []string{name}})
	}
	for _, d := range o.deps {
		check(d)
	}
}

// report records a missing dependency. Several executables can load the same
// library, so it merges reports that differ only in the executable.
func (c *checker) report(o *object, d dlnote.Dep, warning bool, executable *object) {
	if slices.ContainsFunc(d.Soname, c.isProvided) {
		return
	}
	key := fmt.Sprintf("%q %q %q %q", o.path, d.Soname, d.Feature, d.Priority)
	m := c.missing[key]
	if m == nil {
		m = &missing{File{Path: "/" + o.path, Warning: warning, Feature: d.Feature, Priority: d.Priority}, d.Soname}
		c.missing[key] = m
	}
	m.Warning = m.Warning && warning
	if executable != nil && !slices.Contains(m.Executables, "/"+executable.path) {
		m.Executables = append(m.Executables, "/"+executable.path)
	}
}

func (c *checker) isProvided(soname string) bool {
	return slices.ContainsFunc(c.provided, func(pattern string) bool {
		ok, _ := path.Match(pattern, soname) // Run has checked the pattern
		return ok
	})
}

// lookup searches for a library in the same order as ld.so(8). It also returns
// the directory where it found the library.
func (c *checker) lookup(m *mapping, name string) (*object, string) {
	if strings.Contains(name, "/") {
		file, ok := expand(name, m.origin)
		if !ok {
			return nil, ""
		}
		return c.open(file, m.abi), path.Dir(file)
	}
	for _, dir := range c.searchPath(m) {
		if o := c.open(dir+"/"+name, m.abi); o != nil {
			return o, dir
		}
	}
	return nil, ""
}

func (c *checker) searchPath(m *mapping) []string {
	var dirs []string
	add := func(m *mapping, paths []string) {
		for _, p := range paths {
			if dir, ok := expand(p, m.origin); ok {
				dirs = append(dirs, dir)
			}
		}
	}
	// RPATH also applies to what a library loads in turn. An object with a
	// RUNPATH ignores every RPATH, and a loader with a RUNPATH ignores its own.
	if len(m.runpath) == 0 {
		for l := m; l != nil; l = l.loader {
			if len(l.runpath) == 0 {
				add(l, l.rpath)
			}
		}
	}
	add(m, m.runpath)
	dirs = append(dirs, c.confDirs...)
	return append(dirs, defaultDirs(m.abi)...)
}

// open returns the object at an absolute path, if it has the right ABI.
func (c *checker) open(name string, want abi) *object {
	o, ok := c.lookups[name]
	if !ok {
		if resolved, err := resolve(c.fsys, name); err == nil {
			o = c.objects[resolved]
		}
		c.lookups[name] = o
	}
	if o == nil || o.abi != want {
		return nil
	}
	return o
}

// expand replaces $ORIGIN. It returns false for a path that is relative or
// that has another variable.
func expand(p, origin string) (string, bool) {
	p = strings.NewReplacer("$ORIGIN", origin, "${ORIGIN}", origin).Replace(p)
	return p, path.IsAbs(p) && !strings.Contains(p, "$")
}

// multiarch has the directory names that Debian compiles into its loader.
// Images without ld.so.conf, such as distroless ones, depend on them.
var multiarch = map[abi]string{
	{elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_X86_64}:  "x86_64-linux-gnu",
	{elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_AARCH64}: "aarch64-linux-gnu",
	{elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_RISCV}:   "riscv64-linux-gnu",
	{elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_PPC64}:   "powerpc64le-linux-gnu",
	{elf.ELFCLASS64, elf.ELFDATA2MSB, elf.EM_S390}:    "s390x-linux-gnu",
	{elf.ELFCLASS32, elf.ELFDATA2LSB, elf.EM_386}:     "i386-linux-gnu",
	{elf.ELFCLASS32, elf.ELFDATA2LSB, elf.EM_ARM}:     "arm-linux-gnueabihf",
}

func defaultDirs(a abi) []string {
	var dirs []string
	if triplet := multiarch[a]; triplet != "" {
		dirs = append(dirs, "/lib/"+triplet, "/usr/lib/"+triplet)
	}
	if a.class == elf.ELFCLASS64 {
		dirs = append(dirs, "/lib64", "/usr/lib64")
	}
	return append(dirs, "/lib", "/usr/lib")
}
