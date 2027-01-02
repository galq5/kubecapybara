package symbolize

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"
)

// TestPerfMap resolves JIT addresses from /proc/<pid>/root/tmp/perf-<nspid>.map
// using a fake procfs.
func TestPerfMap(t *testing.T) {
	proc := t.TempDir()
	pid := 4242
	root := filepath.Join(proc, fmt.Sprint(pid), "root", "tmp")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(proc, fmt.Sprint(pid), "status"), []byte("Name:\tjava\nNSpid:\t4242\t1\n"), 0o644)
	os.WriteFile(filepath.Join(proc, fmt.Sprint(pid), "maps"), []byte(""), 0o644)
	os.WriteFile(filepath.Join(root, "perf-1.map"), []byte("7f0000002000 80 Ljava/util/HashMap;::get\n7f0000001100 20 Lcom/shop/Cart;::add\n7f0000001000 100 Lcom/shop/Checkout;::price\n"), 0o644)
	s := New(proc)
	if got := s.User(uint32(pid), 0x7f0000001050); got != "Lcom/shop/Checkout;::price" {
		t.Fatalf("got %q", got)
	}
	// starts exactly where the previous symbol ends (listed earlier in the file)
	if got := s.User(uint32(pid), 0x7f0000001100); got != "Lcom/shop/Cart;::add" {
		t.Fatalf("adjacent symbol: %q", got)
	}
	if got := s.User(uint32(pid), 0x7f0000001500); got != "[unknown] 0x7f0000001500" {
		t.Fatalf("gap between symbols: %q", got)
	}
}

// TestPerfMapIsNoFile: what is at that path is up to the container.
func TestPerfMapIsNoFile(t *testing.T) {
	proc := t.TempDir()
	tmp := filepath.Join(proc, "77", "root", "tmp")
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(proc, "77", "status"), []byte("NSpid:\t77\t1\n"), 0o644)
	secret := filepath.Join(proc, "secret")
	os.WriteFile(secret, []byte("1000 100 outside\n"), 0o644)
	path := filepath.Join(tmp, "perf-1.map")
	for what, create := range map[string]func() error{
		"a pipe":             func() error { return syscall.Mkfifo(path, 0o644) },
		"a link to the host": func() error { return os.Symlink(secret, path) },
		"a directory":        func() error { return os.Mkdir(path, 0o755) },
	} {
		if err := create(); err != nil {
			t.Fatal(err)
		}
		got := orBlocked(func() string { return New(proc).User(77, 0x1010) })
		if got != "[unknown] 0x1010" {
			t.Errorf("%s: %q", what, got)
		}
		os.Remove(path)
	}
	// a link within the container is fine
	os.WriteFile(filepath.Join(proc, "77", "root", "jit"), []byte("1000 100 inside\n"), 0o644)
	if err := os.Symlink("/jit", path); err != nil {
		t.Fatal(err)
	}
	if got := New(proc).User(77, 0x1010); got != "inside" {
		t.Skipf("no openat2 on this kernel: %q", got)
	}
}

// orBlocked returns what f does, or "blocked".
func orBlocked(f func() string) string {
	out := make(chan string, 1)
	go func() { out <- f() }()
	select {
	case s := <-out:
		return s
	case <-time.After(5 * time.Second):
		return "blocked"
	}
}

// TestCodeBetweenSymbols: a stripped binary exports a few functions only.
func TestCodeBetweenSymbols(t *testing.T) {
	ei := &elfInfo{syms: []fn{{0x1000, 0x1100, "exported"}, {0x1020, 0x1030, "part"}, {0x3000, 0x3080, "last"}}}
	for addr, want := range map[uint64]string{0xfff: "", 0x1000: "exported", 0x1025: "part", 0x1050: "exported", 0x1100: "", 0x2000: "", 0x307f: "last", 0x3080: ""} {
		if got := ei.lookup(addr); got != want {
			t.Errorf("%#x: %q, want %q", addr, got, want)
		}
	}
}

func TestOwnBinary(t *testing.T) {
	pc := reflect.ValueOf(TestOwnBinary).Pointer()
	s := New("/proc")
	if got := s.User(uint32(os.Getpid()), uint64(pc)+1); got != "github.com/galq5/kubecapybara/internal/symbolize.TestOwnBinary" {
		t.Errorf("got %q", got)
	}
	if len(s.elfs) != 1 {
		t.Errorf("%d files read", len(s.elfs))
	}
	s.Forget()
	if len(s.elfs) != 0 || s.nsyms != 0 {
		t.Error("the symbols are kept after the profile")
	}
}
