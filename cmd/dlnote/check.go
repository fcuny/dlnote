package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"fcuny.net/dlnote/internal/check"
)

func runCheck(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("check", flag.ContinueOnError)
	dir := flags.String("root", "", "")
	var opts check.Options
	flags.Func("skip", "", appendTo(&opts.Skip))
	flags.Func("provided", "", appendTo(&opts.Provided))
	if code, ok := parseFlags(flags, args, stdout, stderr); !ok {
		return code
	}
	if *dir == "" || flags.NArg() > 0 {
		fmt.Fprintf(stderr, "dlnote: check needs --root DIR and takes only options\n%s", usage)
		return exitError
	}

	// check resolves symlinks inside the root by itself. os.Root is a second
	// barrier that keeps it from reading files of the host.
	root, err := os.OpenRoot(*dir)
	if err != nil {
		fmt.Fprintf(stderr, "dlnote: %v\n", err)
		return exitError
	}
	defer root.Close()
	report, err := check.Run(root.FS(), opts)
	if err != nil {
		fmt.Fprintf(stderr, "dlnote: %s: %s\n", *dir, printable(err.Error()))
		return exitError
	}

	code, warnings := exitOK, 0
	var out strings.Builder
	for _, f := range report.Findings {
		if f.Warning {
			warnings++
		} else {
			code = exitMissing
		}
		printFinding(&out, f)
	}
	fmt.Fprintf(&out, "checked %d executables and %d libraries: %d missing, %d warnings\n",
		report.Executables, report.Libraries, len(report.Findings)-warnings, warnings)
	if _, err := io.WriteString(stdout, out.String()); err != nil {
		fmt.Fprintf(stderr, "dlnote: %v\n", err)
		return exitError
	}
	for _, err := range report.Errors {
		fmt.Fprintf(stderr, "dlnote: %s\n", printable(err.Error()))
		code = exitError
	}
	return code
}

// appendTo makes a flag that can be given several times. An empty value is a
// mistake, such as an unset variable in a script.
func appendTo(list *[]string) func(string) error {
	return func(s string) error {
		if s == "" {
			return errors.New("empty value")
		}
		*list = append(*list, s)
		return nil
	}
}

// maxFiles is the number of files that the text output names for a library.
const maxFiles = 3

func printFinding(w io.Writer, f check.Finding) {
	level := "missing"
	if f.Warning {
		level = "warning"
	}
	var sonames, files []string
	for _, s := range f.Soname {
		sonames = append(sonames, printable(s))
	}
	for _, file := range f.Files {
		// A file can need the same library for several features.
		if path := printable(file.Path); !slices.Contains(files, path) {
			files = append(files, path)
		}
	}
	more := ""
	if n := len(files) - maxFiles; n > 0 {
		files = files[:maxFiles]
		more = fmt.Sprintf(" and %d more", n)
	}
	fmt.Fprintf(w, "%s: %s%s, needed by %s%s\n", level, strings.Join(sonames, " | "), reason(f), strings.Join(files, ", "), more)
}

// reason says how a library is needed, unless the plain answer is enough: an
// executable links to it.
func reason(f check.Finding) string {
	switch first := f.Files[0]; {
	case first.Priority != "" && len(first.Executables) > 0:
		return fmt.Sprintf(" (dlopen, %s)", first.Priority)
	case len(first.Executables) == 0:
		return " (no executable loads the files that need it)"
	case first.Warning:
		return " (behind an optional dependency)"
	}
	return ""
}

// printable quotes a string that could confuse a terminal. File names and
// sonames come from the image, which can be hostile.
func printable(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) || r == unicode.ReplacementChar }) {
		return strconv.Quote(s)
	}
	return s
}
