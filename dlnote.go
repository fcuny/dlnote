// Package dlnote reads and encodes the ELF notes that list the libraries a
// binary loads with dlopen().
//
// The note format is UAPI.12, "dlopen() Metadata for ELF Files":
// https://uapi-group.org/specifications/specs/elf_dlopen_metadata/
package dlnote

import (
	json "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Priority says how much a binary needs a dependency.
type Priority string

const (
	// Required means that the binary does not work without the dependency.
	Required Priority = "required"
	// Recommended means that the binary works without the dependency, but most
	// installations should provide it.
	Recommended Priority = "recommended"
	// Suggested means that only secondary functionality needs the dependency.
	Suggested Priority = "suggested"
)

// Dep is one dependency that a binary loads with dlopen().
type Dep struct {
	// Soname lists alternatives, preferred first. One match is enough.
	Soname []string `json:"soname"`
	// Feature names what the dependency enables. When several Deps share a
	// Feature, the feature needs all of them.
	Feature     string `json:"feature,omitzero"`
	Description string `json:"description,omitzero"`
	// Priority is never empty in the result of Read. Encode leaves out an
	// empty Priority, which readers treat as Recommended.
	Priority Priority `json:"priority,omitzero"`
}

// Encode returns deps as the JSON text of a dlopen note.
//
// The result has no trailing NUL and no note header. The header depends on the
// byte order of the target, so the code that writes the note adds both.
//
// Encode returns an error if a Dep breaks the rules of the specification.
func Encode(deps []Dep) ([]byte, error) {
	for i, d := range deps {
		if err := d.validate(); err != nil {
			return nil, fmt.Errorf("dependency %d: %w", i, err)
		}
	}
	return json.Marshal(deps)
}

func (d Dep) validate() error {
	if len(d.Soname) == 0 {
		return errors.New("soname list is missing or empty")
	}
	if slices.Contains(d.Soname, "") {
		return errors.New("soname is an empty string")
	}
	switch d.Priority {
	case "", Required, Recommended, Suggested:
	default:
		return fmt.Errorf("unknown priority %q", string(d.Priority))
	}
	for _, s := range append([]string{d.Feature, d.Description}, d.Soname...) {
		if !utf8.ValidString(s) {
			return fmt.Errorf("invalid UTF-8 in %q", s)
		}
		if strings.ContainsFunc(s, unicode.IsControl) {
			return fmt.Errorf("control character in %q", s)
		}
	}
	return nil
}
