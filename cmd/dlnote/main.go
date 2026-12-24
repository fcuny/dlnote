// Command dlnote reads the ELF notes that list the libraries a binary loads
// with dlopen(), and checks that a root filesystem provides them.
package main

import (
	"debug/elf"
	json "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"fcuny.net/dlnote"
)

const usage = `usage: dlnote read [--json] BINARY...
       dlnote check --root DIR [--json] [--skip DIR]... [--provided SONAME]...

read prints the dlopen notes of each binary. Warnings and errors go to
standard error.

  --json  print one JSON object per binary, one per line

  Exit codes:
    0  every binary has a dlopen note
    1  at least one binary has no dlopen note
    2  the arguments are wrong, or dlnote could not read a binary or its notes

check reports the libraries that the binaries under DIR need and that DIR does
not provide. DIR is the root directory of a system or of an unpacked image.

  --json             print one JSON object, with every file that needs a library
  --skip DIR         ignore a directory; the path is inside the root
  --provided SONAME  accept that a library is missing, because something else
                     provides it; can be a pattern, such as 'libnvidia-*'

  --skip and --provided can be given several times.

  Exit codes:
    0  no executable is broken; there can be warnings
    1  at least one executable can't load a library that it needs
    2  the arguments are wrong, or dlnote could not check a file
`

const (
	exitOK      = 0
	exitNoNote  = 1 // read
	exitMissing = 1 // check
	exitError   = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitError
	}
	switch args[0] {
	case "read":
		return runRead(args[1:], stdout, stderr)
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK
	}
	fmt.Fprintf(stderr, "dlnote: unknown command %q\n%s", args[0], usage)
	return exitError
}

// parseFlags returns false and an exit code if the command must stop.
func parseFlags(flags *flag.FlagSet, args []string, stdout, stderr io.Writer) (int, bool) {
	flags.SetOutput(io.Discard) // print one usage for all commands
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, usage)
		return exitOK, false
	}
	if err != nil {
		fmt.Fprintf(stderr, "dlnote: %v\n%s", err, usage)
		return exitError, false
	}
	return 0, true
}

// result is the output of read --json for one binary.
type result struct {
	File     string           `json:"file"`
	Notes    int              `json:"notes"`
	Deps     []dlnote.Dep     `json:"deps"`
	Warnings []dlnote.Warning `json:"warnings"`
}

func runRead(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("read", flag.ContinueOnError)
	asJSON := flags.Bool("json", false, "")
	if code, ok := parseFlags(flags, args, stdout, stderr); !ok {
		return code
	}
	if flags.NArg() == 0 {
		fmt.Fprintf(stderr, "dlnote: read needs at least one binary\n%s", usage)
		return exitError
	}

	code := exitOK
	for _, path := range flags.Args() {
		m, err := readFile(path)
		if err != nil {
			fmt.Fprintf(stderr, "dlnote: %s: %v\n", path, err)
			code = exitError
			continue
		}
		for _, w := range m.Warnings {
			fmt.Fprintf(stderr, "dlnote: %s: warning: %s\n", path, w)
		}
		if m.Notes == 0 {
			code = max(code, exitNoNote)
		}
		if *asJSON {
			err = json.MarshalWrite(stdout, result{path, m.Notes, m.Deps, m.Warnings})
			if err == nil {
				_, err = fmt.Fprintln(stdout)
			}
		} else {
			err = printText(stdout, path, m)
		}
		if err != nil {
			fmt.Fprintf(stderr, "dlnote: %v\n", err)
			return exitError
		}
	}
	return code
}

// readFile turns a panic into an error, because debug/elf is not hardened
// against malformed files.
func readFile(path string) (m *dlnote.Metadata, err error) {
	defer func() {
		if r := recover(); r != nil {
			m, err = nil, fmt.Errorf("malformed ELF file: %v", r)
		}
	}()
	f, err := elf.Open(path)
	if err != nil {
		// The caller adds the path.
		if pathErr, ok := errors.AsType[*os.PathError](err); ok {
			err = pathErr.Err
		}
		return nil, err
	}
	defer f.Close()
	return dlnote.Read(f)
}

func printText(w io.Writer, path string, m *dlnote.Metadata) error {
	switch {
	case m.Notes == 0:
		_, err := fmt.Fprintf(w, "%s: no dlopen note\n", path)
		return err
	case len(m.Deps) == 0:
		_, err := fmt.Fprintf(w, "%s: the dlopen note lists no dependencies\n", path)
		return err
	}
	fmt.Fprintf(w, "%s:\n", path)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  SONAME\tPRIORITY\tFEATURE\tDESCRIPTION")
	for _, d := range m.Deps {
		feature, description := d.Feature, d.Description
		if feature == "" {
			feature = "-"
		}
		if description == "" {
			description = "-"
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", strings.Join(d.Soname, " | "), d.Priority, feature, description)
	}
	return tw.Flush()
}
