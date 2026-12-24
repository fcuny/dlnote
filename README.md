# dlnote

dlnote reads the ELF notes that list the libraries a binary loads with
`dlopen()`, and checks that a root filesystem provides them. It is a Go library
and a command.

A library loaded with `dlopen()` does not appear in the ELF dependencies of the
binary, so a missing one shows up only at run time.
[UAPI.12](https://uapi-group.org/specifications/specs/elf_dlopen_metadata/)
defines a note, `.note.dlopen`, where a binary declares these libraries.

This project is an experiment. The API can change.

Build the command with `go build ./cmd/dlnote`.

## Read the notes of a binary

```sh
./dlnote read /usr/lib64/libsystemd.so.0
```

`--json` prints one JSON object per binary, one per line:

```json
{"file":"libfoo.so","notes":1,"deps":[{"soname":["libz.so.1"],"feature":"zlib","priority":"recommended"}],"warnings":[]}
```

| Exit code | Meaning |
|---|---|
| 0 | Every binary has a dlopen note. |
| 1 | At least one binary has no dlopen note. |
| 2 | The arguments are wrong, or dlnote could not read a binary or its notes. |

A binary can have a note that lists no dependencies. The command says so, and
exits with 0.

### Warnings

Tools find the note in different ways. dlnote warns when some of them would miss
a note, or misread it:

| Tool | Where it looks | Owner |
|---|---|---|
| `systemd-analyze dlopen-metadata` | `PT_NOTE` program headers | any |
| `dlopen-notes` | the `.note.dlopen` section | `FDO` only |
| dracut | the `.note.dlopen` section | any |

Warnings go to standard error and do not change the exit code.

## Check a root filesystem

```sh
./dlnote check --root /path/to/rootfs
```

`check` reads the `DT_NEEDED` entries and the dlopen notes of every ELF file
under the directory, and reports the libraries that the directory does not
provide. It prints one line per library, and names the files that matter most:

```
missing: libbar.so.1, needed by /usr/bin/foo
warning: libgcrypt.so.20 (dlopen, suggested), needed by /usr/bin/bar, /usr/bin/foo, /usr/lib64/libsystemd.so.0.45.0 and 4 more
checked 257 executables and 259 libraries: 1 missing, 1 warnings
```

`--json` prints one JSON object instead. It has every file, the features and
priorities from the dlopen notes, and the executables that load each file. It
also lists the files that `check` could not read, under `errors`.

| Exit code | Meaning |
|---|---|
| 0 | No executable is broken. There can be warnings. |
| 1 | At least one executable can't load a library that it needs. |
| 2 | The arguments are wrong, or dlnote could not check a file. |

### What fails the check

`check` follows each executable the way the dynamic loader does.

- A missing `DT_NEEDED` library fails the check. So does a missing `required`
  dependency.
- A missing `recommended` or `suggested` dependency is a warning. So is anything
  that is missing only behind such a dependency.
- Some libraries are not loaded by any executable that `check` can see. Most are
  plugins. `check` looks at each one alone, and what it misses is a warning. The
  program that loads the plugin may provide the library in another way.

One available soname satisfies an entry with alternatives. A library counts only
if its ELF class, byte order and machine match the binary.

`check` resolves symlinks inside the directory, as if it were `/`. It never
follows them to the host.

### Ignore what does not matter

Some images carry files for another system, or get libraries from the host:

```sh
./dlnote check --root rootfs --skip /opt/packages --provided 'libnvidia-*' --provided libcuda.so.1
```

- `--skip DIR` ignores a directory inside the root. `check` does not check its
  files, or use them to provide libraries. The directory must exist.
- `--provided SONAME` accepts that a library is missing. It takes a pattern, where
  `*` matches any characters.

You can give both options several times.

### What it leaves out

- It reads `/etc/ld.so.conf`, but the loader reads `/etc/ld.so.cache`. A stale
  cache goes unnoticed.
- It ignores `LD_LIBRARY_PATH`, `/etc/ld.so.preload` and the `nodefaultlib` flag.
- In `RPATH` and `RUNPATH`, it expands `$ORIGIN` but skips entries with `$LIB` or
  `$PLATFORM`, and relative entries.
- It does not look in `glibc-hwcaps` directories. These normally hold faster
  copies of libraries that are also in the main directory.
- It does not read the search path of musl from `/etc/ld-musl-ARCH.path`.
- It does not check symbol versions, or that the dynamic loader itself exists.
- It takes the first alternative that exists. If that library is broken, `check`
  does not try the next one.
- It skips `/dev`, `/proc` and `/sys`.

A default macOS volume ignores case, so an image unpacked there can lose files
whose names differ only in case.

## Library

```go
f, err := elf.Open("libfoo.so")
if err != nil {
	return err
}
defer f.Close()
m, err := dlnote.Read(f)
if err != nil {
	return err
}
for _, d := range m.Deps {
	fmt.Println(d.Soname, d.Priority)
}
```

`Read` sets an absent priority to `recommended`, as the specification asks. It
returns an error when an entry breaks the specification, and ignores unknown
keys.

`Read` checks the notes, but it relies on `debug/elf` for the rest of the file.
That package is not hardened against malicious files and can panic. The command
recovers from such a panic. A program that reads untrusted files with the
library must do the same.

`Encode` turns a list of dependencies into the JSON text of a note. The caller
adds the note header and the trailing NUL.

## Tests

`go test ./...` skips the comparison with the reference tools if clang, lld,
pyelftools or systemd is missing. Set `DLNOTE_REFERENCE_TESTS=1` to make a
missing tool fail the tests, as CI does. On macOS,
[c2vm](https://github.com/fcuny/c2vm) runs it in a Fedora VM:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c -o dlnote.test .
c2vm boot -cpus 4 -memory 4096 -v .:/src fedora -- sh -c 'dnf -yq install clang lld python3-pyelftools systemd && cd /src && DLNOTE_REFERENCE_TESTS=1 ./dlnote.test -test.v -test.run TestReference'
```
