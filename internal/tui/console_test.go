package tui

import (
	"errors"
	"strings"
	"testing"

	"github.com/mattn/go-runewidth"

	"github.com/galq5/kubecapybara/internal/render"
)

// On a text console every frame is plain ASCII, as wide as it was laid out,
// and the current tab and row are marked without colors (tests have none).
func TestTextConsole(t *testing.T) {
	m := demoModel(t, 80, 24)
	m.opts.ASCII, m.keys = true, newKeys(true)
	for _, tab := range m.visible() {
		m.switchTab(tab)
		for _, l := range frameLines(m) {
			a := render.ASCII(l)
			for _, r := range a {
				if r > 126 {
					t.Fatalf("%s: %q in %q", tab, r, a)
				}
			}
			if len(a) != runewidth.StringWidth(l) {
				t.Errorf("%s: %d cells instead of %d: %q", tab, len(a), runewidth.StringWidth(l), a)
			}
		}
		lines := frameLines(m)
		if !strings.Contains(lines[1], tab+"]") {
			t.Errorf("current tab %s not marked: %q", tab, lines[1])
		}
		if m.tableTab() {
			marked := 0
			for _, l := range lines {
				if strings.HasPrefix(l, ">") {
					marked++
				}
			}
			if marked != 1 {
				t.Errorf("%s: %d rows marked as selected, want 1", tab, marked)
			}
		}
	}
	// "tab/>" would read as the > key, which scrolls sideways
	m.switchTab(tabOverview)
	if out := render.ASCII(m.View()); !strings.Contains(out, "tab/right") || !strings.Contains(out, "up/down select") {
		t.Errorf("key names:\n%s", out)
	}
}

// A long error is wrapped: its end says what to do.
func TestErrorIsReadable(t *testing.T) {
	m := demoModel(t, 80, 24)
	m.res = nil
	m.Update(loadedMsg{err: errors.New(`no running agents found in namespace "capybara" (selector "app.kubernetes.io/name=capybara-agent") - is the chart installed in this cluster? If it is in another namespace, pass --agent-namespace`)})
	lines := frameLines(m)
	if out := strings.Join(strings.Fields(strings.Join(lines[2:], " ")), " "); !strings.Contains(out, "pass --agent-namespace") {
		t.Errorf("error cut off:\n%s", strings.Join(lines, "\n"))
	}
	for _, l := range lines {
		if runewidth.StringWidth(l) > 80 {
			t.Errorf("too wide: %q", l)
		}
	}
}
