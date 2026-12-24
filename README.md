# dlnote

dlnote reads the ELF notes that list the libraries a binary loads with
`dlopen()`. It is a Go library and a command.

A library loaded with `dlopen()` does not appear in the ELF dependencies of the
binary, so a missing one shows up only at run time.
[UAPI.12](https://uapi-group.org/specifications/specs/elf_dlopen_metadata/)
defines a note, `.note.dlopen`, where a binary declares these libraries.

This project is an experiment. The API can change.

## Command

```sh
go build ./cmd/dlnote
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

`go test ./...` runs everything except the comparison with the reference tools,
which needs clang, lld, pyelftools and systemd. On macOS,
[c2vm](https://github.com/fcuny/c2vm) runs it in a Fedora VM:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c -o dlnote.test .
c2vm boot -cpus 4 -memory 4096 -v .:/src fedora -- sh -c 'dnf -yq install clang lld python3-pyelftools systemd && cd /src && ./dlnote.test -test.v -test.run TestReference'
```
