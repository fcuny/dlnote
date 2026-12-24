package check

import (
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
)

// maxLinks is the number of symlinks that Linux follows in one path.
const maxLinks = 40

var errTooManyLinks = errors.New("too many levels of symbolic links")

// resolve follows every symlink in name, as if fsys were the root directory.
// Absolute targets start at the root of fsys, and ".." stops there. The result
// is a path without symlinks that fsys accepts.
//
// os.Root can't do this: it rejects absolute symlinks.
func resolve(fsys fs.FS, name string) (string, error) {
	current := "."
	todo := strings.Split(name, "/")
	for links := 0; len(todo) > 0; {
		elem := todo[0]
		todo = todo[1:]
		switch elem {
		case "", ".":
			continue
		case "..":
			current = path.Dir(current) // "." is its own parent
			continue
		}
		next := path.Join(current, elem)
		info, err := fs.Lstat(fsys, next)
		if err != nil {
			return "", err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			current = next
			continue
		}
		if links++; links > maxLinks {
			return "", &fs.PathError{Op: "resolve", Path: name, Err: errTooManyLinks}
		}
		target, err := fs.ReadLink(fsys, next)
		if err != nil {
			return "", err
		}
		if path.IsAbs(target) {
			current = "."
		}
		todo = slices.Concat(strings.Split(target, "/"), todo)
	}
	return current, nil
}

// readFile reads a file after resolving its name.
func readFile(fsys fs.FS, name string) ([]byte, error) {
	resolved, err := resolve(fsys, name)
	if err != nil {
		return nil, err
	}
	return fs.ReadFile(fsys, resolved)
}

// ldSoConf returns the directories that a configuration file of ldconfig
// lists. A missing file lists nothing.
func ldSoConf(fsys fs.FS, name string) ([]string, error) {
	var dirs []string
	seen := map[string]bool{}
	var read func(name string) error
	read = func(name string) error {
		if seen[name] {
			return nil
		}
		seen[name] = true
		b, err := readFile(fsys, name)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		for line := range strings.Lines(string(b)) {
			line, _, _ = strings.Cut(line, "#")
			fields := strings.Fields(line)
			switch {
			case len(fields) == 0:
			case fields[0] == "include":
				for _, pattern := range fields[1:] {
					if !path.IsAbs(pattern) {
						pattern = path.Join(path.Dir(name), pattern)
					}
					files, err := glob(fsys, pattern)
					if err != nil {
						return err
					}
					for _, f := range files {
						if err := read(f); err != nil {
							return err
						}
					}
				}
			case path.IsAbs(fields[0]):
				dirs = append(dirs, fields[0])
			}
		}
		return nil
	}
	return dirs, read(name)
}

// glob expands wildcards in the last element of pattern.
func glob(fsys fs.FS, pattern string) ([]string, error) {
	dir, base := path.Split(pattern)
	resolved, err := resolve(fsys, dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(fsys, resolved)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range entries { // sorted by name, like glob(3)
		ok, err := path.Match(base, e.Name())
		if err != nil {
			return nil, err
		}
		if ok {
			files = append(files, path.Join(dir, e.Name()))
		}
	}
	return files, nil
}
