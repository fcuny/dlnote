package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode"

	"fcuny.net/dlnote/internal/check"
)

func runCheck(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("check", flag.ContinueOnError)
	dir := flags.String("root", "", "")
	if code, ok := parseFlags(flags, args, stdout, stderr); !ok {
		return code
	}
	if *dir == "" || flags.NArg() > 0 {
		fmt.Fprintf(stderr, "dlnote: check needs --root DIR and no other argument\n%s", usage)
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
	report, err := check.Run(root.FS())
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

func printFinding(w io.Writer, f check.Finding) {
	level := "missing"
	if f.Warning {
		level = "warning"
	}
	var sonames []string
	for _, s := range f.Soname {
		sonames = append(sonames, printable(s))
	}
	fmt.Fprintf(w, "%s: %s needs %s", level, printable(f.File), strings.Join(sonames, " | "))
	if f.Priority != "" {
		fmt.Fprintf(w, " (dlopen, %s", f.Priority)
		if f.Feature != "" {
			fmt.Fprintf(w, ", feature %s", printable(f.Feature))
		}
		fmt.Fprint(w, ")")
	}
	switch n := len(f.Executables); {
	case n == 0:
		fmt.Fprint(w, "; no executable loads this file")
	case f.Executables[0] == f.File && n == 1:
	case n == 1:
		fmt.Fprintf(w, "; loaded by %s", printable(f.Executables[0]))
	default:
		fmt.Fprintf(w, "; loaded by %s and %d more", printable(f.Executables[0]), n-1)
	}
	fmt.Fprintln(w)
}

// printable quotes a string that could confuse a terminal. File names and
// sonames come from the image, which can be hostile.
func printable(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) || r == unicode.ReplacementChar }) {
		return strconv.Quote(s)
	}
	return s
}
