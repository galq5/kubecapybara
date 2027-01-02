package bpf

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The objects in the repository are what runs: a change of bpf/ takes effect
// with `make generate`.
func TestObjectsAreFromTheseSources(t *testing.T) {
	list, err := os.ReadFile("sources.sha256")
	if os.IsNotExist(err) {
		if _, err := os.Stat("gen.go"); err != nil {
			t.Skip("runs outside of the repository")
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	compiled := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(list)), "\n") {
		sum, name, _ := strings.Cut(line, "  ")
		compiled[name] = sum
	}
	const dir = "../../bpf"
	for _, pattern := range []string{"*.c", "*.h", "headers/*.h"} {
		files, _ := filepath.Glob(filepath.Join(dir, pattern))
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			name, _ := filepath.Rel(dir, f)
			sum := sha256.Sum256(b)
			if compiled[name] != hex.EncodeToString(sum[:]) {
				t.Errorf("bpf/%s was changed: run `make generate`", name)
			}
			delete(compiled, name)
		}
	}
	for name := range compiled {
		t.Errorf("bpf/%s is gone: run `make generate`", name)
	}
}
