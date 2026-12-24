package dlnote

import (
	json "encoding/json/v2"
	"reflect"
	"strings"
	"testing"
)

func TestEncode(t *testing.T) {
	tests := []struct {
		name string
		deps []Dep
		want string
	}{
		{
			name: "all fields",
			deps: []Dep{{
				Soname:      []string{"libfoo.so.1", "libfoo.so.0"},
				Feature:     "foo",
				Description: "Enables foo",
				Priority:    Suggested,
			}},
			want: `[{"soname":["libfoo.so.1","libfoo.so.0"],"feature":"foo","description":"Enables foo","priority":"suggested"}]`,
		},
		{
			name: "only the mandatory field",
			deps: []Dep{{Soname: []string{"libfoo.so.1"}}},
			want: `[{"soname":["libfoo.so.1"]}]`,
		},
		{
			name: "characters that encoding/json v1 escapes",
			deps: []Dep{{Soname: []string{"a"}, Description: "<&> \u2028\u2029"}},
			want: `[{"soname":["a"],"description":"<&> ` + "\u2028\u2029" + `"}]`,
		},
		{
			name: "quote and backslash",
			deps: []Dep{{Soname: []string{"a"}, Description: `"\`}},
			want: `[{"soname":["a"],"description":"\"\\"}]`,
		},
		{name: "no dependencies", deps: nil, want: `[]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Encode(tt.deps)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestEncodeRejects(t *testing.T) {
	ok := []string{"libfoo.so.1"}
	tests := []struct {
		name string
		dep  Dep
		want string
	}{
		{"no soname", Dep{Feature: "foo"}, "missing or empty"},
		{"empty soname list", Dep{Soname: []string{}}, "missing or empty"},
		{"empty soname", Dep{Soname: []string{"libfoo.so.1", ""}}, "empty string"},
		{"unknown priority", Dep{Soname: ok, Priority: "optional"}, "unknown priority"},
		{"priority in the wrong case", Dep{Soname: ok, Priority: "Required"}, "unknown priority"},
		{"control character in soname", Dep{Soname: []string{"a\x00"}}, "control character"},
		{"control character in feature", Dep{Soname: ok, Feature: "a\x1b"}, "control character"},
		{"control character in description", Dep{Soname: ok, Description: "a\nb"}, "control character"},
		{"DEL", Dep{Soname: ok, Description: "\x7f"}, "control character"},
		{"C1 control character", Dep{Soname: ok, Description: "\u0085"}, "control character"},
		{"invalid UTF-8", Dep{Soname: []string{"a\xff"}}, "invalid UTF-8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Encode([]Dep{{Soname: ok}, tt.dep})
			if err == nil {
				t.Fatalf("got %s, want an error", got)
			}
			if !strings.Contains(err.Error(), tt.want) || !strings.Contains(err.Error(), "dependency 1") {
				t.Errorf("error %q does not name dependency 1 and %q", err, tt.want)
			}
		})
	}
}

// FuzzEncode checks that whatever Encode accepts decodes to the same value and
// has no \u escape.
func FuzzEncode(f *testing.F) {
	f.Add("libfoo.so.1", "foo", "Enables foo", "required")
	f.Add(`\u0041`, "<&>", "\u2028", "")
	f.Fuzz(func(t *testing.T, soname, feature, description, priority string) {
		in := []Dep{{[]string{soname}, feature, description, Priority(priority)}}
		b, err := Encode(in)
		if err != nil {
			t.Skip()
		}
		// Remove escaped backslashes first, so that the text \u0041 is not
		// taken for an escape.
		if strings.Contains(strings.ReplaceAll(string(b), `\\`, ""), `\u`) {
			t.Errorf("%s has a \\u escape", b)
		}
		var out []Dep
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(in, out) {
			t.Errorf("got %q, want %q", out, in)
		}
	})
}
