package render

import (
	"bytes"
	"testing"

	"github.com/charmbracelet/lipgloss"
)

func TestASCIIKeepsTheWidth(t *testing.T) {
	for r, a := range asciiRunes {
		if got, want := len(a), lipgloss.Width(string(r)); got != want {
			t.Errorf("%c: replaced by %d cells, want %d", r, got, want)
		}
	}
	// data can hold anything
	for in, want := range map[string]string{
		"p99 5ms → 9ms": "p99 5ms ->9ms", "\x1b[1m→\x1b[0m": "\x1b[1m>\x1b[0m", "żółw": "???w", "日本": "????", "plain": "plain", "\x1b[1m×\x1b[0m": "\x1b[1mx\x1b[0m",
	} {
		if got := ASCII(in); got != want {
			t.Errorf("ASCII(%q) = %q, want %q", in, got, want)
		}
	}
	var b bytes.Buffer
	if n, err := (ASCIIWriter{&b}).Write([]byte("a · b")); err != nil || n != len("a · b") || b.String() != "a | b" {
		t.Errorf("wrote %q, n=%d, err=%v", b.String(), n, err)
	}
}

func TestNeedsASCII(t *testing.T) {
	for _, c := range []struct {
		env  map[string]string
		want bool
	}{
		{map[string]string{"TERM": "linux", "LANG": "C.UTF-8"}, true}, // the font has no arrows
		{map[string]string{"TERM": "vt220", "LANG": "en_US.UTF-8"}, true},
		{map[string]string{"TERM": "vte-256color", "LANG": "en_US.UTF-8"}, false},
		{map[string]string{"TERM": "xterm-256color", "LANG": "pl_PL.UTF-8"}, false},
		{map[string]string{"TERM": "xterm-256color", "LANG": "en_US.utf8"}, false},
		{map[string]string{"TERM": "xterm-256color", "LANG": "C"}, true},
		{map[string]string{"TERM": "xterm-256color", "LANG": "C.UTF-8", "LC_ALL": "POSIX"}, true},
		{map[string]string{"TERM": "xterm-256color"}, false},
	} {
		if got := NeedsASCII(func(k string) string { return c.env[k] }); got != c.want {
			t.Errorf("%v: %v, want %v", c.env, got, c.want)
		}
	}
}
