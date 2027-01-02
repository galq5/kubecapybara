package render

import (
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// Text consoles (the virtual console of a VM, a serial line) often are not in
// UTF-8 mode, where every byte of an arrow or a sparkline shows up as a
// character of its own, or have no glyph for them. Output for those goes
// through ASCII.

// asciiRunes are replacements of the same width, so layouts stay intact.
var asciiRunes = map[rune]string{
	'→': ">", '←': "<", '↑': "^", '↓': "v", '↳': "`", '⇄': "#", '⟳': "*",
	'·': "|", '•': "*", '…': "~", '–': "-", '—': "-", '×': "x", '≈': "~", '≥': ">", '≤': "<", '∞': "*",
	'µ': "u", 'μ': "u", '²': "2", '✔': "+", '✘': "x",
	'▁': "_", '▂': ".", '▃': ":", '▄': "-", '▅': "=", '▆': "+", '▇': "*", '█': "#", '░': ".", '▌': "|",
	'─': "-", '━': "-", '│': "|", '┃': "|",
	'🦫': "  ",
}

// ASCII replaces every character outside ASCII by something of the same
// width: a look-alike when there is one, otherwise a question mark.
func ASCII(s string) string {
	plain := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			plain = false
			break
		}
	}
	if plain {
		return s
	}
	// A lone ">" between two values ("p99 5ms > 9ms") reads as a comparison.
	s = strings.ReplaceAll(s, " → ", " ->")
	var b strings.Builder
	for _, r := range s {
		if r < 0x80 {
			b.WriteRune(r)
		} else if a, ok := asciiRunes[r]; ok {
			b.WriteString(a)
		} else {
			b.WriteString(strings.Repeat("?", lipgloss.Width(string(r))))
		}
	}
	return b.String()
}

// ASCIIWriter translates what is written to W. Each write must hold whole
// characters, which is the case for formatted text.
type ASCIIWriter struct{ W io.Writer }

func (a ASCIIWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(a.W, ASCII(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// ASCIITerminal is a terminal whose output is translated. It does not embed
// the file, whose WriteString and ReadFrom would bypass the translation.
type ASCIITerminal struct{ F *os.File }

func (t ASCIITerminal) Write(p []byte) (int, error) { return ASCIIWriter{t.F}.Write(p) }
func (t ASCIITerminal) Read(p []byte) (int, error)  { return t.F.Read(p) }
func (t ASCIITerminal) Close() error                { return t.F.Close() }

// Fd lets Bubble Tea recognise the terminal and ask for its size.
func (t ASCIITerminal) Fd() uintptr { return t.F.Fd() }

// NeedsASCII tells from the environment whether the terminal cannot be
// trusted with UTF-8: text consoles and serial lines, and a locale that says
// so. Without any locale (a minimal container, ssh) it is assumed to work.
func NeedsASCII(getenv func(string) string) bool {
	term := getenv("TERM")
	switch term {
	case "linux", "ansi", "dumb":
		return true
	}
	if strings.HasPrefix(term, "cons") {
		return true
	}
	// vt100, vt220; but not vte, which modern terminals are made from
	if n, ok := strings.CutPrefix(term, "vt"); ok && n != "" && n[0] >= '0' && n[0] <= '9' {
		return true
	}
	for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := strings.ToLower(getenv(k)); v != "" {
			return !strings.Contains(v, "utf-8") && !strings.Contains(v, "utf8")
		}
	}
	return false
}
